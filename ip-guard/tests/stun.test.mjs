import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { existsSync } from 'node:fs';
const next = new URL('../probe-stun.next.mjs', import.meta.url);
const file = existsSync(next) ? next : new URL('../probe-stun.mjs', import.meta.url);
const { buildRequest, parseBindingResponse, probe, matchesReject } = await import(file.href);

// RFC 5769 §§2.2 and 2.3. No sockets, DNS or live STUN server required.
const id = Buffer.from('b7e7a701bc34d686fa87dfae', 'hex');
const v4 = Buffer.from(
  '0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220' +
  '002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7' +
  '80280004c07d4c96', 'hex');
const v6 = Buffer.from(
  '010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220' +
  '002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf1' +
  '1784c97c8292c275bfe3ed4180280004c8fb0b4c', 'hex');
const plain = Buffer.from('0101000c2112a442b7e7a701bc34d686fa87dfae0001000800018055c0000201','hex');
const expected = { ip: '192.0.2.1', port: 32853 };
const decode = (buf) => parseBindingResponse(buf, id);
function expectUnknown(result) {
  assert.equal(result.ok, false);
  assert.equal(result.status, 'unknown');
  assert.equal(result.mapped, undefined);
}

test('Binding request has random 96-bit transaction ID', () => {
  const a = buildRequest(), b = buildRequest();
  assert.equal(a.length, 20);
  assert.equal(a.subarray(0, 8).toString('hex'), '000100002112a442');
  assert.ok(!a.subarray(8).equals(b.subarray(8)));
});

test('RFC 5769 IPv4 and IPv6 XOR-MAPPED-ADDRESS', () => {
  assert.deepEqual(decode(v4), { ok: true, mapped: expected });
  assert.deepEqual(decode(v6), { ok: true, mapped: {
    ip: '2001:db8:1234:5678:11:2233:4455:6677', port: 32853,
  } });
});

test('plain MAPPED-ADDRESS and XOR precedence', () => {
  assert.deepEqual(decode(plain).mapped, expected);
  const both = Buffer.concat([plain, v4.subarray(36, 48)]);
  both.writeUInt16BE(24, 2);
  both[31] = 3;
  assert.deepEqual(decode(both).mapped, expected);
});

test('all truncated messages and inconsistent lengths stay unknown', () => {
  for (let end = 0; end < v4.length; end++) expectUnknown(decode(v4.subarray(0, end)));
  expectUnknown(decode(Buffer.concat([v4, Buffer.alloc(4)])));
  const malformed = Buffer.from(v4);
  malformed.writeUInt16BE(0xffff, 74);
  expectUnknown(decode(malformed));
});

test('reject bad type, cookie, transaction ID, attribute length, family and absent mapping', () => {
  for (const [offset, value] of [[0, 0], [4, 0], [8, 0], [22, 1], [23, 7], [25, 9], [25, 2], [20, 0x80]]) {
    const msg = Buffer.from(plain);
    msg[offset] = value;
    expectUnknown(decode(msg));
  }
  const old = Buffer.from(plain);
  old.writeUInt16BE(0x8020, 20);
  expectUnknown(decode(old));
  const empty = Buffer.from(plain.subarray(0, 20));
  empty.writeUInt16BE(0, 2);
  expectUnknown(decode(empty));
});

function fakeNetwork(send) {
  return {
    lookup: (_, options, callback) => callback(null, '192.0.2.3'),
    createSocket: () => Object.assign(new EventEmitter(), { send, close() {} }),
  };
}

test('discard datagrams from unexpected peers and unrelated transactions', async () => {
  const io = fakeNetwork(function(request, port, address) {
    const msg = Buffer.from(plain);
    request.copy(msg, 8, 8, 20);
    msg[31] = 99;
    this.emit('message', msg, { address: '192.0.2.9', port });
    this.emit('message', msg, { address, port: port + 1 });
    msg[8] ^= 1;
    this.emit('message', msg, { address, port });
    msg[8] ^= 1;
    msg[31] = 1;
    this.emit('message', msg, { address, port });
  });
  const result = await probe('example.invalid', 19302, 100, io);
  assert.deepEqual(result.mapped, expected);
  assert.ok(!('raw' in result));
});

test('timeout covers DNS and UDP, errors do not imply protection', async () => {
  const stalledLookup = { lookup() {} };
  for (const io of [stalledLookup, fakeNetwork(() => {})]) {
    const result = await probe('example.invalid', 19302, 5, io);
    expectUnknown(result);
    assert.equal(result.timeout, true);
  }
  const bad = fakeNetwork(function() { this.emit('error', new Error('offline')); });
  expectUnknown(await probe('example.invalid', 19302, 100, bad));
  expectUnknown(await probe('example.invalid', 19302, 100, {
    lookup: (_, __, callback) => callback(new Error('offline')),
  }));
});

test('CLI emits exactly one JSON object on invalid arguments, without a network request', () => {
  const path = fileURLToPath(file);
  const output = spawnSync(process.execPath, [path, 'example.invalid', '0', '10'], {
    encoding: 'utf8', timeout: 3000,
  });
  assert.equal(output.status, 0);
  assert.equal(output.stderr, '');
  expectUnknown(JSON.parse(output.stdout));
});


test('accept only the current Node socket, Google target and exact UDP rejection', () => {
  const line='[UDP] 198.18.0.1:50002(node.exe) --> stun.l.google.com:19302 match AND(((Network,udp) && (DstPort,19302) && (ProcessNameRegex,(?i)^node\\.exe$))) using REJECT';
  const ok = s => matchesReject(s,50002,'192.0.2.1');
  assert.ok(ok(line));
  assert.ok(ok(line.replace('stun.l.google.com','192.0.2.1')));
  for (const [a,b] of [['50002','50003'],['node.exe','app.exe'],['REJECT','DIRECT'],['REJECT','REJECT-DROP'],['stun.l.google.com','192.0.2.3'],['19302','3478'],['UDP','TCP']]) assert.equal(ok(line.replace(a,b)),false);
});
