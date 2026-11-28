
const http = require("http");
const tls = require("tls");
const net = require("net");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const HOST = "integration.niceappdomain.com";
const NICE_PORT = 7890;

function json(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(data));
}

function authorized(req) {
  const expected = process.env.RELAY_SECRET || "";
  const supplied = req.headers["x-relay-secret"] || "";

  if (!expected || !supplied) return false;

  const a = Buffer.from(expected);
  const b = Buffer.from(supplied);

  return a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

async function getNhkPassword() {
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
    throw new Error(`MyNice login failed: HTTP ${tokenResponse.status}`);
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
    throw new Error(`MyNice user lookup failed: HTTP ${userResponse.status}`);
  }

  const userData = await userResponse.json();
  const data = userData.data || userData;

  const normalizeMac = value =>
    String(value || "").replace(/[^a-fA-F0-9]/g, "").toUpperCase();

  const wantedMac = normalizeMac(targetMac);

  for (const device of (data.smartDevices || [])) {
    for (const item of (device.accessoryCredentials || [])) {
      if (normalizeMac(item.accessoryMacAddress) === wantedMac) {
        if (item.accessoryPassword) {
          return item.accessoryPassword;
        }
      }
    }
  }

  throw new Error("Accessory password not found for target MAC");
}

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
          finish({ error: error.message });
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
      finish({ error: error.message });
    });
  });
}

const page = `<!doctype html>
<html>
<head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nice Relay Test</title></head>
<body style="font-family:Arial;max-width:500px;margin:40px auto;padding:15px">
<h2>Nice NHK CONNECT test</h2>
<p>Enter your relay secret. It will be sent only to this server.</p>
<input id="secret" type="password" placeholder="RELAY_SECRET"
style="width:100%;padding:12px;box-sizing:border-box">
<button onclick="run()" style="margin-top:12px;padding:12px">
Run NHK CONNECT test</button>
<pre id="result" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre>
<script>
async function run() {
 const secret = document.getElementById("secret").value;
 const out = document.getElementById("result");
 out.textContent = "Testing...";
 try {
  const r = await fetch("/api/test-connect", {
   method: "POST",
   headers: { "x-relay-secret": secret }
  });
  out.textContent = JSON.stringify(await r.json(), null, 2);
 } catch(e) {
  out.textContent = String(e);
 }
}
</script>
</body></html>`;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");

  if (req.method === "GET" && url.pathname === "/") {
    return json(res, 200, {
      success: true,
      service: "nice-relay",
      status: "running"
    });
  }

  if (req.method === "GET" && url.pathname === "/test-connect") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(page);
  }

  if (req.method === "POST" && url.pathname === "/api/test-connect") {
    if (!authorized(req)) {
      return json(res, 401, { success: false, error: "Unauthorized" });
    }

    try {
      const nhkPassword = await getNhkPassword();

      const username = process.env.NHK_USERNAME;
      const source = process.env.NHK_SOURCE_ID;
      const target = process.env.NHK_TARGET_MAC;

      if (!username || !source || !target) {
        throw new Error("Missing NHK environment variables");
      }

      const cc = crypto.randomBytes(4).toString("hex").toUpperCase();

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

      const result = await connectAndSend(xml);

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

  return json(res, 404, { success: false, error: "Not found" });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Nice relay listening on port ${PORT}`);
});
