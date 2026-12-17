import { randomFillSync } from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns';
import { pathToFileURL } from 'node:url';

const COOKIE = 0x2112a442;
const MAPPED = 0x0001;
const XOR_MAPPED = 0x0020;
const unknown = (error) => ({ ok: false, status: 'unknown', error });

export function buildRequest() {
  const request = Buffer.alloc(20);
  request.writeUInt16BE(0x0001, 0);
  request.writeUInt32BE(COOKIE, 4);
  randomFillSync(request, 8, 12);
  return request;
}

function readAddress(value, xorMask) {
  const family = value[1];
  const size = family === 1 ? 4 : family === 2 ? 16 : 0;
  if (!size || value.length !== 4 + size) return null;
  const port = value.readUInt16BE(2) ^ (xorMask ? COOKIE >>> 16 : 0);
  if (!port) return null;
  const address = Buffer.from(value.subarray(4));
  if (xorMask) {
    // RFC 8489 §14.2: IPv4 uses the cookie, IPv6 uses cookie + transaction ID.
    for (let i = 0; i < size; i++) address[i] ^= xorMask[i];
  }
  if (family === 1) return { ip: address.join('.'), port };
  const groups = address.toString('hex').match(/.{4}/g);
  const ip = new URL('http://[' + groups.join(':') + ']/').hostname.slice(1, -1);
  return { ip, port };
}

export function parseBindingResponse(msg, transactionId) {
  if (!Buffer.isBuffer(msg) || msg.length < 20 || msg.readUInt16BE(0) !== 0x0101 ||
      msg.readUInt32BE(4) !== COOKIE || !Buffer.isBuffer(transactionId) ||
      !msg.subarray(8, 20).equals(transactionId)) return unknown('invalid-response');
  const bodyLength = msg.readUInt16BE(2);
  if (bodyLength % 4 || bodyLength !== msg.length - 20) return unknown('invalid-length');

  let plain, xor;
  for (let p = 20; p < msg.length;) {
    if (p + 4 > msg.length) return unknown('truncated-attribute');
    const type = msg.readUInt16BE(p);
    const length = msg.readUInt16BE(p + 2);
    const end = p + 4 + length;
    const next = end + ((4 - length % 4) % 4);
    if (next > msg.length) return unknown('truncated-attribute');
    if (type === MAPPED || type === XOR_MAPPED) {
      const mask = type === XOR_MAPPED ? msg.subarray(4, 20) : null;
      const address = readAddress(msg.subarray(p + 4, end), mask);
      if (!address) return unknown('invalid-mapping');
      if (type === XOR_MAPPED) xor ??= address;
      else plain ??= address;
    }
    p = next;
  }
  const mapped = xor ?? plain;
  return mapped ? { ok: true, mapped } : unknown('missing-mapping');
}

// This samples one IPv4 UDP path. A timeout cannot prove that UDP is blocked.
export function probe(server, port, waitMs, { lookup = dns.lookup, createSocket = dgram.createSocket } = {}) {
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535 ||
      !Number.isInteger(waitMs) || waitMs < 1 || waitMs > 120000) {
    return Promise.resolve(unknown('invalid-arguments'));
  }
  return new Promise((resolve) => {
    let socket, done = false;
    const timer = setTimeout(() => finish({ ...unknown('timeout'), timeout: true }), waitMs);
    function finish(result) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { socket?.close(); } catch { /* socket not yet bound */ }
      resolve(result);
    }
    try {
      lookup(server, { family: 4 }, (error, address) => {
        if (done) return;
        if (error || !address) return finish(unknown('dns-lookup-failed'));
        try {
          const request = buildRequest();
          const id = request.subarray(8);
          socket = createSocket('udp4');
          const start = Date.now();
          socket.on('message', (msg, peer) => {
            if (done || peer.address !== address || peer.port !== port ||
                msg.length < 20 || !msg.subarray(8, 20).equals(id)) return;
            const result = parseBindingResponse(msg, id);
            finish({ ...result, rttMs: Date.now() - start });
          });
          socket.on('error', () => finish(unknown('socket-error')));
          socket.send(request, port, address, (err) => {
            if (err) finish(unknown('send-failed'));
          });
        } catch {
          finish(unknown('socket-error'));
        }
      });
    } catch {
      finish(unknown('dns-lookup-failed'));
    }
  });
}


import fs from 'node:fs';
import http from 'node:http';

export function matchesReject(message, sourcePort, address) {
  if (!Number.isInteger(sourcePort) || sourcePort < 1 || !address || typeof message !== 'string') return false;
  const src = message.match(/^\[UDP\] [\d.]+:(\d+)\(node\.exe\) --> (\S+):19302 /i);
  return !!src && Number(src[1]) === sourcePort &&
    (src[2] === 'stun.l.google.com' || src[2] === address) &&
    message.endsWith(String.raw` match AND(((Network,udp) && (DstPort,19302) && (ProcessNameRegex,(?i)^node\.exe$))) using REJECT`);
}

// Correlate this socket with a single explicit routing decision. Never store the log.
async function checkedProbe(server, port, wait) {
  if (process.platform !== 'win32' || server !== 'stun.l.google.com' || port !== 19302 ||
      !Number.isInteger(wait) || wait < 1000 || wait > 120000) return probe(server, port, wait);
  const base = '\\\\.\\pipe\\';
  let paths = [];
  try { paths = fs.readdirSync(base).filter(n => /^verge-mihomo-production-[a-f0-9]{64}$/i.test(n)); } catch {}
  if (paths.length !== 1) return probe(server, port, wait);
  let req, sourcePort, address, buffer = '', rejected = false;
  try {
    req = http.get({socketPath:base + paths[0], path:'/logs?level=info', agent:false}, res => {
      res.on('error', () => {});
      if (res.statusCode !== 200) return res.destroy();
      res.setEncoding('utf8');
      res.on('data', chunk => {
        const lines = (buffer + chunk).split('\n');
        buffer = lines.pop().slice(-8192);
        for (const line of lines) {
          try { if (matchesReject(JSON.parse(line).payload, sourcePort, address)) rejected = true; } catch {}
        }
      });
    });
    req.on('error', () => {});
    await new Promise(resolve => setTimeout(resolve, 150));
    const result = await probe(server, port, wait, {
      lookup: (name, opts, cb) => dns.lookup(name, opts, (err, ip) => { address = ip; cb(err, ip); }),
      createSocket: type => {
        const sock = dgram.createSocket(type);
        sock.once('listening', () => { sourcePort = sock.address().port; });
        return sock;
      },
    });
    return result.timeout && rejected ? {ok:false,status:'blocked',rejectVerified:true} : result;
  } finally { req?.destroy(); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [server = 'stun.l.google.com', port = '19302', wait = '6000'] = process.argv.slice(2);
  const result = await checkedProbe(server, Number(port), Number(wait));
  // Flush exactly one JSON line before exiting, including on a DNS timeout.
  process.stdout.write(JSON.stringify(result) + '\n', () => process.exit(0));
}
