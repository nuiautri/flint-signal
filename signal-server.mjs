import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 8787);
const HOST_KEY = process.env.FLINT_HOST_KEY || "12345";
const TURN = [
  {
    urls: [
      "turn:global.relay.metered.ca:80",
      "turn:global.relay.metered.ca:80?transport=tcp",
      "turn:global.relay.metered.ca:443",
      "turns:global.relay.metered.ca:443?transport=tcp",
    ],
    username: "f5a596130ecb46d39119d074",
    credential: "osyWy+J93cIC/uJh",
  },
];

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const rooms = new Map();

function randomCode(len) {
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += ALPHABET[bytes[i] % ALPHABET.length];
  return out;
}

function sendFrame(socket, payload) {
  if (!socket || socket.destroyed) return;
  const data = Buffer.from(JSON.stringify(payload), "utf8");
  const len = data.length;
  let header = len < 126 ? Buffer.from([0x81, len]) : Buffer.from([0x81, 126, len >> 8, len & 0xff]);
  socket.write(Buffer.concat([header, data]));
}

function handleMessage(client, m) {
  const refuse = (reason) => sendFrame(client.socket, { t: "error", reason });
  const room = rooms.get(client.code);
  switch (m.t) {
    case "host": {
      if (client.code) return;
      if (m.key !== HOST_KEY) return refuse("The host key is wrong.");
      let code = randomCode(8);
      while (rooms.has(code)) code = randomCode(8);
      const secret = randomCode(32);
      client.code = code;
      client.isHost = true;
      rooms.set(code, { host: client, secret, guests: new Map() });
      sendFrame(client.socket, { t: "hosted", code, secret, turn: TURN });
      break;
    }
    case "resume": {
      const old = rooms.get(m.code);
      if (client.code || !old || m.secret !== old.secret) return refuse("That session has ended.");
      if (old.host && old.host.socket !== client.socket) {
        old.host.code = "";
        old.host.socket.destroy();
      }
      client.code = m.code;
      client.isHost = true;
      old.host = client;
      sendFrame(client.socket, { t: "hosted", code: m.code, secret: old.secret, turn: TURN });
      break;
    }
    case "knock": {
      if (client.code) return;
      const target = rooms.get(m.code);
      if (!target) return refuse("That lobby code is not valid.");
      if (!target.host) return refuse("The host is reconnecting.");
      client.code = m.code;
      client.peer = randomCode(16);
      target.guests.set(client.peer, { client, accepted: false });
      sendFrame(target.host.socket, {
        t: "knock",
        peer: client.peer,
        name: m.name,
        nonce: m.nonce,
        proof: m.proof,
        resume: m.resume,
      });
      sendFrame(client.socket, { t: "waiting" });
      break;
    }
    case "accept":
    case "reject": {
      if (!client.isHost || !room || !room.guests.has(m.peer)) return;
      const g = room.guests.get(m.peer);
      if (m.t === "accept") {
        g.accepted = true;
        sendFrame(g.client.socket, { t: "accepted", turn: TURN });
      } else {
        room.guests.delete(m.peer);
        sendFrame(g.client.socket, { t: "rejected" });
        g.client.socket.destroy();
      }
      break;
    }
    case "signal": {
      if (!room || !m.data) return;
      if (client.isHost) {
        const g = room.guests.get(m.peer);
        if (g && g.accepted) sendFrame(g.client.socket, { t: "signal", data: m.data });
      } else {
        const g = room.guests.get(client.peer);
        if (g && g.accepted && room.host) sendFrame(room.host.socket, { t: "signal", peer: client.peer, data: m.data });
      }
      break;
    }
    case "turn": {
      if (room) sendFrame(client.socket, { t: "turn", turn: TURN });
      break;
    }
    case "close": {
      if (client.isHost && room) {
        rooms.delete(client.code);
        for (const g of room.guests.values()) {
          sendFrame(g.client.socket, { t: "closed" });
          g.client.socket.destroy();
        }
        sendFrame(client.socket, { t: "closed" });
      }
      break;
    }
    case "ping": {
      sendFrame(client.socket, { t: "pong" });
      break;
    }
  }
}

const server = http.createServer((_, res) => {
  res.writeHead(200);
  res.end("Flint signaling running");
});

server.on("upgrade", (req, socket) => {
  const key = req.headers["sec-websocket-key"];
  if (!key) return socket.destroy();
  const accept = crypto
    .createHash("sha1")
    .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    .digest("base64");
  socket.write(
    `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  const client = { socket, code: "", peer: "", isHost: false };
  let buffer = Buffer.alloc(0);
  socket.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 2) {
      const op = buffer[0] & 0x0f,
        masked = (buffer[1] & 0x80) !== 0;
      let len = buffer[1] & 0x7f,
        offset = 2;
      if (len === 126) {
        if (buffer.length < 4) return;
        len = buffer.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buffer.length < 10) return;
        len = Number(buffer.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buffer.length < offset + maskLen + len) return;
      const payload = Buffer.alloc(len);
      if (masked) {
        const mask = buffer.subarray(offset, offset + 4),
          raw = buffer.subarray(offset + 4, offset + 4 + len);
        for (let i = 0; i < len; i++) payload[i] = raw[i] ^ mask[i % 4];
      } else buffer.copy(payload, 0, offset, offset + len);
      buffer = buffer.subarray(offset + maskLen + len);
      if (op === 8) return socket.destroy();
      if (op === 9) {
        socket.write(Buffer.from([0x8a, 0x00]));
        continue;
      }
      if (op === 1) {
        try {
          handleMessage(client, JSON.parse(payload.toString("utf8")));
        } catch {}
      }
    }
  });
  socket.on("close", () => {
    const room = rooms.get(client.code);
    if (!room) return;
    if (client.isHost && room.host === client) room.host = null;
    else if (!client.isHost && room.guests.has(client.peer)) {
      room.guests.delete(client.peer);
      if (room.host) sendFrame(room.host.socket, { t: "left", peer: client.peer });
    }
  });
  socket.on("error", () => {});
});

server.listen(PORT, "0.0.0.0", () => console.log(`Listening on 0.0.0.0:${PORT} (Host key: ${HOST_KEY})`));
