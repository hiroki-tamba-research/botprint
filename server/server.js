"use strict";

/**
 * Botprint server. Node 20+, zero npm dependencies (node:http only).
 *
 * Routes:
 *   GET  /            demo checkout page
 *   GET  /botprint.js client snippet
 *   POST /v1/check    score one signal payload, return the verdict JSON
 *   GET  /healthz     liveness probe
 *
 * Hardening notes:
 * - Request bodies are capped; oversized payloads get 413, malformed JSON
 *   gets 400. Neither can crash the process: the handler is wrapped and
 *   the scorer is a pure function over untrusted-but-shape-checked input.
 * - Nothing is stored. The verdict is computed and returned; the server
 *   keeps no per-visitor state, sets no cookies, and logs no payloads.
 */

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { scoreSignals } = require("./scoring");

const PORT = Number(process.env.PORT || 3210);
const MAX_BODY_BYTES = 64 * 1024; // signal payloads are ~2-4 KB; 64 KB is generous

const ROOT = path.join(__dirname, "..");
const DEMO_PAGE = path.join(ROOT, "demo", "index.html");
const CLIENT_SNIPPET = path.join(ROOT, "client", "botprint.js");

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function sendFile(res, filePath, contentType) {
  fs.readFile(filePath, (err, data) => {
    if (err) {
      sendJson(res, 404, { error: "not_found" });
      return;
    }
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": data.length,
      "Cache-Control": "no-cache",
    });
    res.end(data);
  });
}

// Read a request body with a hard cap. We keep draining after the cap is
// hit so the socket finishes cleanly, but we stop buffering: a hostile
// client cannot grow our memory by streaming forever.
function readBody(req, callback) {
  const chunks = [];
  let received = 0;
  let overflow = false;
  req.on("data", (chunk) => {
    received += chunk.length;
    if (received > MAX_BODY_BYTES) {
      overflow = true;
      return;
    }
    chunks.push(chunk);
  });
  req.on("end", () => {
    if (overflow) {
      callback(new Error("payload_too_large"));
      return;
    }
    callback(null, Buffer.concat(chunks).toString("utf8"));
  });
  req.on("error", () => callback(new Error("read_error")));
}

function handleCheck(req, res) {
  readBody(req, (err, text) => {
    if (err) {
      if (err.message === "payload_too_large") {
        sendJson(res, 413, { error: "payload_too_large", limit: MAX_BODY_BYTES });
      } else {
        sendJson(res, 400, { error: "read_error" });
      }
      return;
    }

    let payload;
    try {
      payload = JSON.parse(text);
    } catch (parseErr) {
      // Malformed JSON is a client bug or a probe; either way it is a 400,
      // never a crash and never a verdict.
      sendJson(res, 400, { error: "invalid_json" });
      return;
    }

    const signals =
      payload && typeof payload === "object" && payload.signals && typeof payload.signals === "object"
        ? payload.signals
        : {};

    // Server-side observations: what the request itself says, independent
    // of what the client claims. Header presence (Accept-Language above
    // all) is hard for hand-rolled HTTP clients to fake consistently.
    const server = {
      userAgent: req.headers["user-agent"] || null,
      acceptLanguage: req.headers["accept-language"] || null,
      ip: req.socket.remoteAddress || null,
      headers: Object.keys(req.headers),
    };

    const verdict = scoreSignals(signals, server);
    sendJson(res, 200, verdict);
  });
}

const server = http.createServer((req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    if (req.method === "GET" && url.pathname === "/") {
      sendFile(res, DEMO_PAGE, "text/html; charset=utf-8");
    } else if (req.method === "GET" && url.pathname === "/botprint.js") {
      sendFile(res, CLIENT_SNIPPET, "text/javascript; charset=utf-8");
    } else if (req.method === "GET" && url.pathname === "/healthz") {
      sendJson(res, 200, { ok: true });
    } else if (req.method === "POST" && url.pathname === "/v1/check") {
      handleCheck(req, res);
    } else {
      sendJson(res, 404, { error: "not_found" });
    }
  } catch (err) {
    // Last-resort guard: a routing bug must answer 500, not hang.
    sendJson(res, 500, { error: "internal_error" });
  }
});

// Exported for tests; only listen when run directly.
if (require.main === module) {
  server.listen(PORT, () => {
    console.log("Botprint server listening on http://localhost:" + PORT);
    console.log("Demo checkout: http://localhost:" + PORT + "/");
  });
}

module.exports = { server, MAX_BODY_BYTES };
