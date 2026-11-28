
const https = require("https");
const tls = require("tls");
const net = require("net");

const PORT = process.env.PORT || 3000;
const HOST = "integration.niceappdomain.com";
const NICE_PORT = 7890;

const server = https.createServer((req, res) => {
  if (req.url === "/") {
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({
      success: true,
      service: "nice-relay",
      status: "running"
    }));
  }

  if (req.url === "/test-tcp") {
    const socket = net.connect(NICE_PORT, HOST);

    socket.setTimeout(5000);

    socket.on("connect", () => {
      socket.destroy();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        success: true,
        test: "TCP",
        host: HOST,
        port: NICE_PORT
      }));
    });

    socket.on("timeout", () => {
      socket.destroy();
      res.writeHead(504);
      res.end(JSON.stringify({ success: false, error: "TCP timeout" }));
    });

    socket.on("error", (err) => {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ success: false, error: err.message }));
    });

    return;
  }

  if (req.url === "/test-tls") {
    const socket = tls.connect({
      host: HOST,
      port: NICE_PORT,
      rejectUnauthorized: false,
      servername: HOST,
      timeout: 8000
    });

    socket.on("secureConnect", () => {
      const result = {
        success: true,
        test: "TLS",
        host: HOST,
        port: NICE_PORT,
        authorized: socket.authorized,
        authorizationError: socket.authorizationError || null,
        protocol: socket.getProtocol(),
        cipher: socket.getCipher()?.name || null
      };

      socket.destroy();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(result));
    });

    socket.on("timeout", () => {
      socket.destroy();
      res.writeHead(504);
      res.end(JSON.stringify({ success: false, error: "TLS timeout" }));
    });

    socket.on("error", (err) => {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ success: false, error: err.message }));
    });

    return;
  }

  res.writeHead(404);
  res.end("Not found");
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Nice relay listening on port ${PORT}`);
});
