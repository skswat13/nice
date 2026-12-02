const http = require("http");
const tls = require("tls");
const net = require("net");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const HOST = "integration.niceappdomain.com";
const NICE_PORT = 7890;

// =====================================================
// NHK QUEUE – iba jedna komunikácia s bránou naraz
// =====================================================

let nhkQueue = Promise.resolve();

function runNhkExclusive(task) {
  const run = nhkQueue.then(task, task);

  nhkQueue = run.then(
    () => undefined,
    () => undefined
  );

  return run;
}

// STATUS – súbežné požiadavky zdieľajú jedno spojenie

let statusInFlight = null;

function getStatusExclusive() {
  if (statusInFlight) {
    return statusInFlight;
  }

  statusInFlight = runNhkExclusive(async () => {
    const password = await getNhkPassword();
    return await connectAndGetStatus(password);
  }).finally(() => {
    statusInFlight = null;
  });

  return statusInFlight;
}

// =====================================================
// CACHE NHK HESLA
// =====================================================

let nhkPasswordCache = {
  value: null,
  expiresAt: 0
};

// =====================================================
// JSON RESPONSE
// =====================================================

function json(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json"
  });

  res.end(JSON.stringify(data));
}

// =====================================================
// AUTHORIZATION
// =====================================================

function authorized(req) {
  const expected = process.env.RELAY_SECRET || "";
  const supplied = req.headers["x-relay-secret"] || "";

  if (!expected || !supplied) return false;

  const a = Buffer.from(expected);
  const b = Buffer.from(supplied);

  return a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

// =====================================================
// GET NHK PASSWORD – CACHE 10 MINUTES
// =====================================================

async function getNhkPassword() {

  if (
    nhkPasswordCache.value &&
    Date.now() < nhkPasswordCache.expiresAt
  ) {
    return nhkPasswordCache.value;
  }

  const email = process.env.MYNICE_EMAIL;
  const password = process.env.MYNICE_PASSWORD;
  const targetMac = process.env.NHK_TARGET_MAC;

  if (!email || !password || !targetMac) {
    throw new Error("Missing MyNice environment variables");
  }

  const basic = Buffer.from(
    "android-client-id:android-client-id_21"
  ).toString("base64");

  const tokenResponse = await fetch(
    "https://integration.niceappdomain.com/myNiceCloud/oauth/token",
    {
      method: "POST",
      headers: {
        "Authorization": `Basic ${basic}`,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json"
      },
      body: new URLSearchParams({
        username: email,
        password: password,
        grant_type: "password"
      })
    }
  );

  if (!tokenResponse.ok) {
    throw new Error(
      `MyNice login failed: HTTP ${tokenResponse.status}`
    );
  }

  const tokenData = await tokenResponse.json();

  if (!tokenData.access_token) {
    throw new Error("MyNice did not return an access token");
  }

  const userResponse = await fetch(
    "https://integration.niceappdomain.com/myNiceCloud/api/v1/macrouser/user",
    {
      headers: {
        "Authorization": `Bearer ${tokenData.access_token}`,
        "Accept": "application/json"
      }
    }
  );

  if (!userResponse.ok) {
    throw new Error(
      `MyNice user lookup failed: HTTP ${userResponse.status}`
    );
  }

  const userData = await userResponse.json();
  const data = userData.data || userData;

  const normalizeMac = value =>
    String(value || "")
      .replace(/[^a-fA-F0-9]/g, "")
      .toUpperCase();

  const wantedMac = normalizeMac(targetMac);

  for (const device of (data.smartDevices || [])) {
    for (const item of (device.accessoryCredentials || [])) {

      if (normalizeMac(item.accessoryMacAddress) === wantedMac) {

        if (item.accessoryPassword) {

          nhkPasswordCache.value = item.accessoryPassword;

          nhkPasswordCache.expiresAt =
            Date.now() + 10 * 60 * 1000;

          return item.accessoryPassword;
        }
      }
    }
  }

  throw new Error(
    "Accessory password not found for target MAC"
  );
}

// =====================================================
// CONNECT AND SEND – NHK CONNECT TEST
// =====================================================

function connectAndSend(xml) {
  return new Promise((resolve, reject) => {

    const socket = tls.connect({
      host: HOST,
      port: NICE_PORT,
      servername: HOST,
      rejectUnauthorized: false
    });

    let settled = false;
    let chunks = [];
    let requestWritten = false;

    const finish = result => {
      if (settled) return;

      settled = true;

      clearTimeout(timer);
      socket.destroy();

      resolve({
        requestWritten,
        ...result
      });
    };

    const timer = setTimeout(() => {
      finish({
        timedOut: true,
        remoteClosed: false,
        responseEndedWithETX: false,
        receivedBytes: Buffer.concat(chunks).length,
        responseHex: Buffer.concat(chunks).toString("hex"),
        responseText: Buffer.concat(chunks).toString("utf8")
      });
    }, 7000);

    socket.once("secureConnect", () => {

      const frame = Buffer.concat([
        Buffer.from([0x02]),
        Buffer.from(xml, "utf8"),
        Buffer.from([0x03])
      ]);

      socket.write(frame, error => {

        if (error) {
          finish({
            error: error.message
          });

          return;
        }

        requestWritten = true;
      });
    });

    socket.on("data", chunk => {

      chunks.push(chunk);

      const received = Buffer.concat(chunks);
      const ended = received.includes(0x03);

      if (ended) {
        finish({
          timedOut: false,
          remoteClosed: false,
          responseEndedWithETX: true,
          receivedBytes: received.length,
          responseHex: received.toString("hex"),
          responseText: received.toString("utf8")
        });
      }
    });

    socket.once("end", () => {

      const received = Buffer.concat(chunks);

      finish({
        timedOut: false,
        remoteClosed: true,
        responseEndedWithETX: received.includes(0x03),
        receivedBytes: received.length,
        responseHex: received.toString("hex"),
        responseText: received.toString("utf8")
      });
    });

    socket.once("close", () => {

      if (!settled) {

        const received = Buffer.concat(chunks);

        finish({
          timedOut: false,
          remoteClosed: true,
          responseEndedWithETX: received.includes(0x03),
          receivedBytes: received.length,
          responseHex: received.toString("hex"),
          responseText: received.toString("utf8")
        });
      }
    });

    socket.once("error", error => {
      finish({
        error: error.message
      });
    });
  });
}

// =====================================================
// CRYPTOGRAPHY
// =====================================================

function sha256(data) {
  return crypto
    .createHash("sha256")
    .update(data)
    .digest();
}

function hexToBuffer(value) {
  if (
    !/^[0-9a-fA-F]+$/.test(value) ||
    value.length % 2 !== 0
  ) {
    throw new Error("Invalid hexadecimal value");
  }

  return Buffer.from(value, "hex");
}

function reverseBuffer(buffer) {
  return Buffer.from(buffer).reverse();
}

// =====================================================
// NHK FRAME READER
// =====================================================


function isT4EventFrame(frame) {
  const xml = frame.toString("utf8")
    .replace(/[\x02\x03]/g, "");

  return /<Event\b[^>]*\btype=["']T4_EVENT["']/i.test(xml);
}

function isNhkResponseFrame(frame, expectedType, expectedId) {
  const xml = frame.toString("utf8")
    .replace(/[\x02\x03]/g, "")
    .trim();

  if (!/^<Response\b/i.test(xml)) return false;

  const type = extractAttribute(xml, "Response", "type");
  const id = extractAttribute(xml, "Response", "id");

  if (expectedType && type !== expectedType) return false;
  if (expectedId && id !== String(expectedId)) return false;

  return true;
}

function createFrameReader(socket) {
  let buffer = Buffer.alloc(0);
  const waiters = [];
  const pendingFrames = [];

  function deliverFrame(frame) {
    // T4_EVENT nie je odpoveď na našu požiadavku.
    // Neodovzdávame ho čakajúcemu CONNECT/STATUS/CHANGE.
    if (isT4EventFrame(frame)) {
      return;
    }

    const index = waiters.findIndex(waiter =>
      !waiter.predicate || waiter.predicate(frame)
    );

    if (index >= 0) {
      const waiter = waiters.splice(index, 1)[0];
      clearTimeout(waiter.timer);
      waiter.resolve(frame);
      return;
    }

    // Iné odpovede si ponecháme pre prípad,
    // že na ne bude čakať nasledujúca požiadavka.
    pendingFrames.push(frame);

    if (pendingFrames.length > 20) {
      pendingFrames.shift();
    }
  }

  function flush() {
    while (true) {
      const start = buffer.indexOf(0x02);

      if (start < 0) {
        buffer = Buffer.alloc(0);
        return;
      }

      if (start > 0) {
        buffer = buffer.subarray(start);
      }

      const end = buffer.indexOf(0x03, 1);

      if (end < 0) return;

      const frame = Buffer.from(buffer.subarray(0, end + 1));
      buffer = buffer.subarray(end + 1);

      deliverFrame(frame);
    }
  }

  socket.on("data", chunk => {
    buffer = Buffer.concat([buffer, chunk]);
    flush();
  });

  return function readFrame(timeoutMs = 7000, predicate = null) {
    return new Promise((resolve, reject) => {

      const pendingIndex = pendingFrames.findIndex(frame =>
        !predicate || predicate(frame)
      );

      if (pendingIndex >= 0) {
        const frame = pendingFrames.splice(pendingIndex, 1)[0];
        resolve(frame);
        return;
      }

      const waiter = {
        resolve,
        reject,
        predicate,
        timer: null
      };

      waiter.timer = setTimeout(() => {
        const index = waiters.indexOf(waiter);

        if (index >= 0) {
          waiters.splice(index, 1);
        }

        reject(new Error("NHK response timeout"));
      }, timeoutMs);

      waiters.push(waiter);
    });
  };
}

// =====================================================
// WRITE NHK FRAME
// =====================================================

function writeFrame(socket, xml) {

  return new Promise((resolve, reject) => {

    const frame = Buffer.concat([
      Buffer.from([0x02]),
      Buffer.from(xml, "utf8"),
      Buffer.from([0x03])
    ]);

    socket.write(frame, error => {

      if (error) {
        reject(error);
      } else {
        resolve();
      }
    });
  });
}

// =====================================================
// XML ATTRIBUTE
// =====================================================

function extractAttribute(xml, tag, attribute) {

  const tagMatch = xml.match(
    new RegExp(`<${tag}\\b([^>]*)>`, "i")
  );

  if (!tagMatch) return null;

  const attrMatch = tagMatch[1].match(
    new RegExp(`\\b${attribute}="([^"]*)"`, "i")
  );

  return attrMatch ? attrMatch[1] : null;
}

// =====================================================
// NHK LOGS
// =====================================================

async function connectAndGetLogs(nhkPassword) {

  const username = process.env.NHK_USERNAME;
  const source = process.env.NHK_SOURCE_ID;
  const target = process.env.NHK_TARGET_MAC;

  if (!username || !source || !target) {
    throw new Error("Missing NHK environment variables");
  }

  const cc = crypto.randomBytes(4)
    .toString("hex")
    .toUpperCase();

  const escapeXml = value =>
    String(value).replace(/[&<>"']/g, char => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&apos;"
    })[char]);

  const socket = tls.connect({
    host: HOST,
    port: NICE_PORT,
    servername: HOST,
    rejectUnauthorized: false
  });

  try {

    await new Promise((resolve, reject) => {

      socket.once("secureConnect", resolve);
      socket.once("error", reject);

      socket.setTimeout(15000, () => {
        reject(
          new Error("TLS connection timeout")
        );
      });
    });

    socket.setTimeout(0);

    const readFrame = createFrameReader(socket);

    // CONNECT

    const connectXml =
      `<Request id="1" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="CONNECT" gw="production"><Authentication username="${escapeXml(username)}" cc="${cc}"/></Request>`;

    await writeFrame(socket, connectXml);

    const connectFrame = await readFrame(
  7000,
  frame => isNhkResponseFrame(frame, "CONNECT", "1")
);

    const connectResponse =
      connectFrame.toString("utf8");

    const sc = extractAttribute(
      connectResponse,
      "Authentication",
      "sc"
    );

    const sessionId = extractAttribute(
      connectResponse,
      "Response",
      "id"
    );

    if (!sc || !sessionId) {
      throw new Error(
        "CONNECT response missing session data: " +
        connectResponse
      );
    }

    // SESSION PASSWORD

    const sessionPassword = sha256(Buffer.concat([
      hexToBuffer(nhkPassword),
      reverseBuffer(hexToBuffer(sc)),
      reverseBuffer(hexToBuffer(cc))
    ]));

    // LOGS

    const logsId = 513;

    const prefix =
      `<Request id="${logsId}" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="LOGS" gw="production"><Interface/><Device/><Sign>`;

    const suffix = `</Sign></Request>`;

    const signPosition = prefix.indexOf("<Sign>");

    const unsignedBytes = Buffer.from(
      prefix.substring(0, signPosition),
      "utf8"
    );

    const firstHash = sha256(unsignedBytes);

    const signature = sha256(
      Buffer.concat([
        firstHash,
        sessionPassword
      ])
    ).toString("base64");

    const logsXml = prefix + signature + suffix;

    await writeFrame(socket, logsXml);

    const logsFrame = await readFrame(
  10000,
  frame => isNhkResponseFrame(frame, "LOGS", String(logsId))
);

    const logsResponse =
      logsFrame.toString("utf8");

    return {
      success: true,
      test: "NHK LOGS VIA RENDER",

      connect: {
        response: connectResponse.replace(
          /[\x02\x03]/g,
          ""
        )
      },

      logs: {
        requestId: logsId,
        signatureGenerated: true,
        responseBytes: logsFrame.length,
        responseHex: logsFrame.toString("hex"),

        response: logsResponse.replace(
          /[\x02\x03]/g,
          ""
        )
      }
    };

  } finally {
    socket.destroy();
  }
}

// =====================================================
// NHK STATUS
// =====================================================

async function connectAndGetStatus(nhkPassword) {

  const username = process.env.NHK_USERNAME;
  const source = process.env.NHK_SOURCE_ID;
  const target = process.env.NHK_TARGET_MAC;

  if (!username || !source || !target) {
    throw new Error("Missing NHK environment variables");
  }

  const cc = crypto.randomBytes(4)
    .toString("hex")
    .toUpperCase();

  const escapeXml = value =>
    String(value).replace(/[&<>"']/g, char => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&apos;"
    })[char]);

  const socket = tls.connect({
    host: HOST,
    port: NICE_PORT,
    servername: HOST,
    rejectUnauthorized: false
  });

  try {

    await new Promise((resolve, reject) => {

      socket.once("secureConnect", resolve);
      socket.once("error", reject);

      socket.setTimeout(15000, () => {
        reject(
          new Error("TLS connection timeout")
        );
      });
    });

    socket.setTimeout(0);

    const readFrame = createFrameReader(socket);

    // CONNECT

    const connectXml =
      `<Request id="1" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="CONNECT" gw="production"><Authentication username="${escapeXml(username)}" cc="${cc}"/></Request>`;

    await writeFrame(socket, connectXml);

    const connectFrame = await readFrame(
  7000,
  frame => isNhkResponseFrame(frame, "CONNECT", "1")
);

    const connectResponse =
      connectFrame.toString("utf8");

    const sc = extractAttribute(
      connectResponse,
      "Authentication",
      "sc"
    );

    const sessionId = extractAttribute(
      connectResponse,
      "Response",
      "id"
    );

    if (!sc || !sessionId) {
      throw new Error(
        "CONNECT response missing session data: " +
        connectResponse
      );
    }

    // SESSION PASSWORD

    const sessionPassword = sha256(Buffer.concat([
      hexToBuffer(nhkPassword),
      reverseBuffer(hexToBuffer(sc)),
      reverseBuffer(hexToBuffer(cc))
    ]));

    // STATUS

    const statusId = 513;

    const prefix =
      `<Request id="${statusId}" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="STATUS" gw="production"><Interface/><Device/><Sign>`;

    const suffix = `</Sign></Request>`;

    const unsignedBytes = Buffer.from(
      prefix.substring(0, prefix.indexOf("<Sign>")),
      "utf8"
    );

    const firstHash = sha256(unsignedBytes);

    const signature = sha256(
      Buffer.concat([
        firstHash,
        sessionPassword
      ])
    ).toString("base64");

    const statusXml = prefix + signature + suffix;

    await writeFrame(socket, statusXml);

    const statusFrame = await readFrame(
  10000,
  frame => isNhkResponseFrame(frame, "STATUS", String(statusId))
);

    const statusResponse = statusFrame
      .toString("utf8")
      .replace(/[\x02\x03]/g, "");

    return {
      success: true,
      test: "NHK STATUS VIA RENDER",
      requestId: statusId,
      signatureGenerated: true,
      responseBytes: statusFrame.length,
      response: statusResponse
    };

  } finally {
    socket.destroy();
  }
}

// =====================================================
// NHK INFO
// =====================================================

async function connectAndGetInfo(nhkPassword) {

  const username = process.env.NHK_USERNAME;
  const source = process.env.NHK_SOURCE_ID;
  const target = process.env.NHK_TARGET_MAC;

  if (!username || !source || !target) {
    throw new Error("Missing NHK environment variables");
  }

  const cc = crypto.randomBytes(4)
    .toString("hex")
    .toUpperCase();

  const escapeXml = value =>
    String(value).replace(/[&<>"']/g, char => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&apos;"
    })[char]);

  const socket = tls.connect({
    host: HOST,
    port: NICE_PORT,
    servername: HOST,
    rejectUnauthorized: false
  });

  try {

    await new Promise((resolve, reject) => {

      socket.once("secureConnect", resolve);
      socket.once("error", reject);

      socket.setTimeout(15000, () => {
        reject(
          new Error("TLS connection timeout")
        );
      });
    });

    socket.setTimeout(0);

    const readFrame = createFrameReader(socket);

    const connectXml =
      `<Request id="1" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="CONNECT" gw="production"><Authentication username="${escapeXml(username)}" cc="${cc}"/></Request>`;

    await writeFrame(socket, connectXml);

    const connectFrame = await readFrame(
  7000,
  frame => isNhkResponseFrame(frame, "CONNECT", "1")
);

    const connectResponse =
      connectFrame.toString("utf8");

    const sc = extractAttribute(
      connectResponse,
      "Authentication",
      "sc"
    );

    if (!sc) {
      throw new Error(
        "CONNECT response missing session data"
      );
    }

    const sessionPassword = sha256(Buffer.concat([
      hexToBuffer(nhkPassword),
      reverseBuffer(hexToBuffer(sc)),
      reverseBuffer(hexToBuffer(cc))
    ]));

    const infoId = 513;

    const prefix =
      `<Request id="${infoId}" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="INFO" gw="production"><Sign>`;

    const suffix = `</Sign></Request>`;

    const unsignedBytes = Buffer.from(
      prefix.substring(0, prefix.indexOf("<Sign>")),
      "utf8"
    );

    const signature = sha256(
      Buffer.concat([
        sha256(unsignedBytes),
        sessionPassword
      ])
    ).toString("base64");

    await writeFrame(
      socket,
      prefix + signature + suffix
    );

    const infoFrame = await readFrame(
  10000,
  frame => isNhkResponseFrame(frame, "INFO", String(infoId))
);

    return {
      success: true,
      test: "NHK INFO VIA RENDER",
      requestId: infoId,
      responseBytes: infoFrame.length,

      response: infoFrame.toString("utf8")
        .replace(/[\x02\x03]/g, "")
    };

  } finally {
    socket.destroy();
  }
}

// =====================================================
// NHK CHANGE – OPEN / CLOSE / STOP
// =====================================================

async function connectAndPreviewChange(
  nhkPassword,
  action,
  sendToGate = false,
  serviceWrapper = false
) {

  const username = process.env.NHK_USERNAME;
  const source = process.env.NHK_SOURCE_ID;
  const target = process.env.NHK_TARGET_MAC;

  if (!["open", "close", "stop"].includes(action)) {
    throw new Error("Invalid DoorAction");
  }

  const escapeXml = value =>
    String(value).replace(/[&<>"']/g, char => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&apos;"
    })[char]);

  const cc = crypto.randomBytes(4)
    .toString("hex")
    .toUpperCase();

  const socket = tls.connect({
    host: HOST,
    port: NICE_PORT,
    servername: HOST,
    rejectUnauthorized: false
  });

  try {

    await new Promise((resolve, reject) => {

      socket.once("secureConnect", resolve);
      socket.once("error", reject);

      socket.setTimeout(15000, () => {
        reject(
          new Error("TLS connection timeout")
        );
      });
    });

    socket.setTimeout(0);

    const readFrame = createFrameReader(socket);

    const connectXml =
      `<Request id="1" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="CONNECT" gw="production"><Authentication username="${escapeXml(username)}" cc="${cc}"/></Request>`;

    await writeFrame(socket, connectXml);

    const connectFrame = await readFrame(
  7000,
  frame => isNhkResponseFrame(frame, "CONNECT", "1")
);

    const connectResponse =
      connectFrame.toString("utf8");

    const sc = extractAttribute(
      connectResponse,
      "Authentication",
      "sc"
    );

    if (!sc) {
      throw new Error(
        "CONNECT response missing session data"
      );
    }

    const sessionPassword = sha256(Buffer.concat([
      hexToBuffer(nhkPassword),
      reverseBuffer(hexToBuffer(sc)),
      reverseBuffer(hexToBuffer(cc))
    ]));

    const serviceXml = serviceWrapper
      ? `<Services><Service><DoorAction>${action}</DoorAction></Service></Services>`
      : `<Services><DoorAction>${action}</DoorAction></Services>`;

    const prefix =
      `<Request id="513" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="CHANGE" gw="production"><Interface/><Devices><Device id="1">${serviceXml}</Device></Devices><Sign>`;

    const unsignedBytes = Buffer.from(
      prefix.substring(0, prefix.indexOf("<Sign>")),
      "utf8"
    );

    const signature = sha256(Buffer.concat([
      sha256(unsignedBytes),
      sessionPassword
    ])).toString("base64");

    const xml =
      prefix + signature + "</Sign></Request>";

    let response = null;

    if (sendToGate) {

      socket.setTimeout(15000, () =>
        socket.destroy(
          new Error("NHK CHANGE response timeout")
        )
      );

      await writeFrame(socket, xml);

      const responseFrame = await readFrame(
  10000,
  frame => isNhkResponseFrame(frame, "CHANGE", "513")
);

      socket.setTimeout(0);

      response = responseFrame.toString("utf8");
    }

    return {
      success: true,

      test: sendToGate
        ? "NHK CHANGE SENT"
        : "NHK CHANGE PREVIEW",

      action,
      requestId: 513,
      sentToGate: sendToGate,
      signatureGenerated: true,

      responseBytes: response
        ? Buffer.byteLength(response, "utf8")
        : 0,

      response,

      xml: sendToGate
        ? undefined
        : xml
    };

  } finally {
    socket.destroy();
  }
}

// =====================================================
// TEST PAGE
// =====================================================

const page = `<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nice Relay Test</title>
</head>

<body style="font-family:Arial;max-width:500px;margin:40px auto;padding:15px">

<h2>Nice NHK CONNECT test</h2>

<p>Enter your relay secret. It will be sent only to this server.</p>

<input id="secret" type="password" placeholder="RELAY_SECRET"
style="width:100%;padding:12px;box-sizing:border-box">

<button onclick="run()" style="margin-top:12px;padding:12px">
Run NHK CONNECT test
</button>

<button onclick="runLogs()" style="margin-top:12px;padding:12px">
Run NHK LOGS test
</button>

<button onclick="runStatus()" style="margin-top:12px;padding:12px">
Run NHK STATUS test
</button>

<button onclick="runInfo()" style="margin-top:12px;padding:12px">
Run NHK INFO test
</button>

<button onclick="runPreviewChange()" style="margin-top:12px;padding:12px">
Run NHK CHANGE PREVIEW
</button>

<button onclick="runPreviewChangeService()" style="margin-top:12px;padding:12px">
Run NHK CHANGE PREVIEW (Service wrapper)
</button>

<button onclick="runRealChange('open')"
style="margin-top:12px;padding:12px;background:#b42318;color:white">
SEND REAL OPEN COMMAND
</button>

<pre id="result" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre>

<script>

async function run() {

 const secret = document.getElementById("secret").value;
 const out = document.getElementById("result");

 out.textContent = "Testing...";

 try {

  const r = await fetch("/api/test-connect", {
   method: "POST",
   headers: {
    "x-relay-secret": secret
   }
  });

  out.textContent = JSON.stringify(
   await r.json(),
   null,
   2
  );

 } catch(e) {
  out.textContent = String(e);
 }
}

async function runLogs() {

 const secret = document.getElementById("secret").value;
 const out = document.getElementById("result");

 out.textContent = "Testing NHK LOGS...";

 try {

  const r = await fetch("/api/test-logs", {
   method: "POST",
   headers: {
    "x-relay-secret": secret
   }
  });

  out.textContent = JSON.stringify(
   await r.json(),
   null,
   2
  );

 } catch(e) {
  out.textContent = String(e);
 }
}

async function runStatus() {

 const secret = document.getElementById("secret").value;
 const out = document.getElementById("result");

 out.textContent = "Testing NHK STATUS...";

 try {

  const r = await fetch("/api/test-status", {
   method: "POST",
   headers: {
    "x-relay-secret": secret
   }
  });

  out.textContent = JSON.stringify(
   await r.json(),
   null,
   2
  );

 } catch(e) {
  out.textContent = String(e);
 }
}

async function runInfo() {

 const secret = document.getElementById("secret").value;
 const out = document.getElementById("result");

 out.textContent = "Testing NHK INFO...";

 try {

  const r = await fetch("/api/test-info", {
   method: "POST",
   headers: {
    "x-relay-secret": secret
   }
  });

  out.textContent = JSON.stringify(
   await r.json(),
   null,
   2
  );

 } catch(e) {
  out.textContent = String(e);
 }
}

async function runPreviewChange() {

  const secret = document.getElementById("secret").value;
  const out = document.getElementById("result");

  out.textContent = "Generating NHK CHANGE preview...";

  try {

    const r = await fetch("/api/preview-change", {
      method: "POST",
      headers: {
        "x-relay-secret": secret
      }
    });

    out.textContent = JSON.stringify(
      await r.json(),
      null,
      2
    );

  } catch (e) {
    out.textContent = String(e);
  }
}

async function runPreviewChangeService() {

  const secret = document.getElementById("secret").value;
  const out = document.getElementById("result");

  out.textContent = "Generating NHK CHANGE preview with Service wrapper...";

  try {
    const r = await fetch("/api/preview-change-service", {
      method: "POST",
      headers: { "x-relay-secret": secret }
    });

    out.textContent = JSON.stringify(await r.json(), null, 2);
  } catch (e) {
    out.textContent = String(e);
  }
}

async function runRealChange(action) {

  if (!confirm(
    "Naozaj odoslať príkaz " + action.toUpperCase() +
    " na fyzickú bránu?"
  )) return;

  const secret = document.getElementById("secret").value;
  const out = document.getElementById("result");

  out.textContent = "Sending NHK CHANGE command...";

  try {

    const r = await fetch("/api/change/" + action, {
      method: "POST",
      headers: {
        "x-relay-secret": secret
      }
    });

    out.textContent = JSON.stringify(
      await r.json(),
      null,
      2
    );

  } catch (e) {
    out.textContent = String(e);
  }
}

</script>
</body>
</html>`;

// =====================================================
// HTTP SERVER
// =====================================================

const server = http.createServer(async (req, res) => {

  const url = new URL(
    req.url,
    "http://localhost"
  );

  // ROOT

  if (
    req.method === "GET" &&
    url.pathname === "/"
  ) {

    return json(res, 200, {
      success: true,
      service: "nice-relay",
      status: "running"
    });
  }

  // TEST PAGE

  if (
    req.method === "GET" &&
    url.pathname === "/test-connect"
  ) {

    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8"
    });

    return res.end(page);
  }

  // =================================================
  // TEST CONNECT
  // =================================================

  if (
    req.method === "POST" &&
    url.pathname === "/api/test-connect"
  ) {

    if (!authorized(req)) {
      return json(res, 401, {
        success: false,
        error: "Unauthorized"
      });
    }

    try {

      const nhkPassword = await getNhkPassword();

      const username = process.env.NHK_USERNAME;
      const source = process.env.NHK_SOURCE_ID;
      const target = process.env.NHK_TARGET_MAC;

      if (!username || !source || !target) {
        throw new Error(
          "Missing NHK environment variables"
        );
      }

      const cc = crypto.randomBytes(4)
        .toString("hex")
        .toUpperCase();

      const escapeXml = value =>
        String(value).replace(/[&<>"']/g, char => ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&apos;"
        })[char]);

      const xml =
        `<Request id="1" protocolType="NHK" protocolVersion="1.0" source="${escapeXml(source)}" target="${escapeXml(target)}" type="CONNECT" gw="production"><Authentication username="${escapeXml(username)}" cc="${cc}"/></Request>`;

      const result = await runNhkExclusive(
        () => connectAndSend(xml)
      );

      return json(res, 200, {
        success: true,
        test: "NHK CONNECT VIA RENDER",
        hasNhkPassword: Boolean(nhkPassword),
        host: HOST,
        port: NICE_PORT,
        requestId: 1,
        cc,
        diagnostics: result
      });

    } catch (error) {

      return json(res, 500, {
        success: false,
        test: "NHK CONNECT VIA RENDER",
        error: error.message
      });
    }
  }

  // =================================================
  // TEST LOGS
  // =================================================

  if (
    req.method === "POST" &&
    url.pathname === "/api/test-logs"
  ) {

    if (!authorized(req)) {
      return json(res, 401, {
        success: false,
        error: "Unauthorized"
      });
    }

    try {

      const nhkPassword = await getNhkPassword();

      const result = await runNhkExclusive(
        () => connectAndGetLogs(nhkPassword)
      );

      return json(res, 200, result);

    } catch (error) {

      return json(res, 500, {
        success: false,
        test: "NHK LOGS VIA RENDER",
        error: error.message
      });
    }
  }

  // =================================================
  // TEST STATUS
  // =================================================

  if (
    req.method === "POST" &&
    url.pathname === "/api/test-status"
  ) {

    if (!authorized(req)) {
      return json(res, 401, {
        success: false,
        error: "Unauthorized"
      });
    }

    try {

      const result = await getStatusExclusive();

      return json(res, 200, result);

    } catch (error) {

      return json(res, 500, {
        success: false,
        test: "NHK STATUS VIA RENDER",
        error: error.message
      });
    }
  }

  // =================================================
  // TEST INFO
  // =================================================

  if (
    req.method === "POST" &&
    url.pathname === "/api/test-info"
  ) {

    if (!authorized(req)) {
      return json(res, 401, {
        success: false,
        error: "Unauthorized"
      });
    }

    try {

      const nhkPassword = await getNhkPassword();

      const result = await runNhkExclusive(
        () => connectAndGetInfo(nhkPassword)
      );

      return json(res, 200, result);

    } catch (error) {

      return json(res, 500, {
        success: false,
        test: "NHK INFO VIA RENDER",
        error: error.message
      });
    }
  }

  // =================================================
  // PREVIEW CHANGE
  // =================================================

  if (
    req.method === "POST" &&
    url.pathname === "/api/preview-change"
  ) {

    if (!authorized(req)) {
      return json(res, 401, {
        success: false,
        error: "Unauthorized"
      });
    }

    try {

      const nhkPassword = await getNhkPassword();

      const result = await runNhkExclusive(
        () => connectAndPreviewChange(
          nhkPassword,
          "open"
        )
      );

      return json(res, 200, result);

    } catch (error) {

      return json(res, 500, {
        success: false,
        test: "NHK CHANGE PREVIEW",
        error: error.message
      });
    }
  }

  // =================================================
  // PREVIEW CHANGE WITH SERVICE WRAPPER – READ ONLY
  // =================================================

  if (
    req.method === "POST" &&
    url.pathname === "/api/preview-change-service"
  ) {

    if (!authorized(req)) {
      return json(res, 401, {
        success: false,
        error: "Unauthorized"
      });
    }

    try {
      const nhkPassword = await getNhkPassword();

      const result = await runNhkExclusive(
        () => connectAndPreviewChange(
          nhkPassword,
          "open",
          false,
          true
        )
      );

      return json(res, 200, {
        ...result,
        test: "NHK CHANGE PREVIEW WITH SERVICE WRAPPER",
        sentToGate: false
      });

    } catch (error) {
      return json(res, 500, {
        success: false,
        test: "NHK CHANGE PREVIEW WITH SERVICE WRAPPER",
        error: error.message
      });
    }
  }

  // =================================================
  // REAL CHANGE – OPEN / CLOSE / STOP
  // =================================================

  const changeMatch = url.pathname.match(
    /^\/api\/change\/(open|close|stop)$/
  );

  if (
    req.method === "POST" &&
    changeMatch
  ) {

    if (!authorized(req)) {
      return json(res, 401, {
        success: false,
        error: "Unauthorized"
      });
    }

    try {

      const nhkPassword = await getNhkPassword();

      const result = await runNhkExclusive(
        () => connectAndPreviewChange(
          nhkPassword,
          changeMatch[1],
          true
        )
      );

      return json(res, 200, result);

    } catch (error) {

      return json(res, 500, {
        success: false,
        test: "NHK CHANGE SENT",
        error: error.message
      });
    }
  }

  // NOT FOUND

  return json(res, 404, {
    success: false,
    error: "Not found"
  });
});

// =====================================================
// START SERVER
// =====================================================

server.listen(PORT, "0.0.0.0", () => {
  console.log(
    `Nice relay listening on port ${PORT}`
  );
});
