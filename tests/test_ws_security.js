#!/usr/bin/env node
/**
 * Step 07 — WebSocket framing & upgrade policy adversarial test suite.
 * Exercises real TCP/HTTP/TLS/WS sockets against an isolated bridge instance
 * on a disposable loopback port and temporary SOKO_CONFIG_DIR.
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');
const tls = require('tls');
const { spawn } = require('child_process');
const { WebSocket, WebSocketServer } = require('ws');

const { TlsEngine } = require('../packages/security/src/tlsEngine');

const TEMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-ws-sec-'));
const BRIDGE_SCRIPT = path.resolve(__dirname, '../scripts/soko_bridge.js');

let passed = 0;
let total = 0;

async function itAsync(name, fn) {
  total++;
  try {
    await fn();
    passed++;
    console.log(`  ✓ [PASS] ${name}`);
  } catch (err) {
    console.error(`  ✗ [FAIL] ${name}`);
    console.error(`    ${err && err.stack ? err.stack : err}`);
    throw err;
  }
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

function startBridge(port, extraEnv = {}) {
  const proc = spawn(process.execPath, [BRIDGE_SCRIPT], {
    env: {
      ...process.env,
      PORT: String(port),
      SOKO_CONFIG_DIR: TEMP_DIR,
      SOKO_DISABLE_MUSIC_CONNECTOR: '1',
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  return new Promise((resolve, reject) => {
    let settled = false;
    let out = '';
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try { proc.kill('SIGKILL'); } catch {}
        reject(new Error(`Bridge startup timeout on port ${port}\n${out}`));
      }
    }, 10000);

    const onData = (chunk) => {
      out += chunk.toString('utf8');
      if (!settled && out.includes('Soko Universal Connection Bridge running on port')) {
        settled = true;
        clearTimeout(timer);
        resolve(proc);
      }
    };
    proc.stdout.on('data', onData);
    proc.stderr.on('data', onData);
    proc.once('exit', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Bridge exited prematurely (code ${code})\n${out}`));
      }
    });
  });
}

function stopBridge(proc) {
  return new Promise((resolve) => {
    if (!proc || proc.exitCode !== null) return resolve();
    const timer = setTimeout(() => {
      try { proc.kill('SIGKILL'); } catch {}
      resolve();
    }, 2000);
    proc.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    try { proc.kill('SIGTERM'); } catch {}
  });
}

function rawUpgrade(port, headers, { useTls = false, byteByByte = false, extraAfterUpgrade = null } = {}) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const lines = [
      'GET / HTTP/1.1',
      ...headers,
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Key: ${key}`,
      'Sec-WebSocket-Version: 13',
      '',
      '',
    ];
    const reqBuf = Buffer.from(lines.join('\r\n'), 'utf8');
    const connectOpts = useTls
      ? { host: '127.0.0.1', port, rejectUnauthorized: false }
      : { host: '127.0.0.1', port };
    const socket = (useTls ? tls.connect : net.connect)(connectOpts);

    let rx = Buffer.alloc(0);
    let done = false;
    const timer = setTimeout(() => {
      if (!done) {
        done = true;
        socket.destroy();
        reject(new Error('rawUpgrade timed out'));
      }
    }, 5000);

    const finish = (result) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ ...result, socket });
    };

    socket.on('error', (err) => {
      if (!done) {
        done = true;
        clearTimeout(timer);
        resolve({ error: err, statusCode: 0, head: Buffer.alloc(0), raw: rx.toString('utf8'), socket });
      }
    });

    socket.on('data', (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      const sep = rx.indexOf('\r\n\r\n');
      if (sep !== -1) {
        const headerText = rx.subarray(0, sep).toString('utf8');
        const head = rx.subarray(sep + 4);
        const match = headerText.match(/^HTTP\/1\.[01]\s+(\d{3})/);
        const statusCode = match ? Number(match[1]) : 0;
        finish({ statusCode, headerText, head });
      }
    });

    const onConnect = () => {
      if (byteByByte) {
        let i = 0;
        const step = () => {
          if (done || socket.destroyed) return;
          if (i < reqBuf.length) {
            socket.write(reqBuf.subarray(i, i + 1));
            i++;
            setImmediate(step);
          } else if (extraAfterUpgrade) {
            socket.write(extraAfterUpgrade);
          }
        };
        step();
      } else if (extraAfterUpgrade) {
        socket.write(Buffer.concat([reqBuf, extraAfterUpgrade]));
      } else {
        socket.write(reqBuf);
      }
    };

    socket.once(useTls ? 'secureConnect' : 'connect', onConnect);
  });
}

function buildClientFrame(payloadBuf, { fin = true, rsv = 0, opcode = 1, masked = true } = {}) {
  const byte0 = (fin ? 0x80 : 0x00) | (rsv & 0x70) | (opcode & 0x0f);
  const len = payloadBuf.length;
  let header;
  if (len <= 125) {
    header = Buffer.from([byte0, (masked ? 0x80 : 0x00) | len]);
  } else if (len <= 65535) {
    header = Buffer.alloc(4);
    header[0] = byte0;
    header[1] = (masked ? 0x80 : 0x00) | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = byte0;
    header[1] = (masked ? 0x80 : 0x00) | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  if (!masked) return Buffer.concat([header, payloadBuf]);
  const mask = crypto.randomBytes(4);
  const body = Buffer.alloc(len);
  for (let i = 0; i < len; i++) body[i] = payloadBuf[i] ^ mask[i % 4];
  return Buffer.concat([header, mask, body]);
}

function parseServerFrames(buf) {
  const frames = [];
  let offset = 0;
  while (buf.length - offset >= 2) {
    const b0 = buf[offset];
    const b1 = buf[offset + 1];
    const opcode = b0 & 0x0f;
    let len = b1 & 0x7f;
    let hdrLen = 2;
    if (len === 126) {
      if (buf.length - offset < 4) break;
      len = buf.readUInt16BE(offset + 2);
      hdrLen = 4;
    } else if (len === 127) {
      if (buf.length - offset < 10) break;
      len = Number(buf.readBigUInt64BE(offset + 2));
      hdrLen = 10;
    }
    if (buf.length - offset < hdrLen + len) break;
    frames.push({ opcode, payload: buf.subarray(offset + hdrLen, offset + hdrLen + len) });
    offset += hdrLen + len;
  }
  return { frames, rest: buf.subarray(offset) };
}

function waitForClose(socket, timeoutMs = 4000) {
  return new Promise((resolve) => {
    let buf = Buffer.alloc(0);
    let closeCode = null;
    let settled = false;
    const finish = (timedOut = false) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const parsed = parseServerFrames(buf);
      for (const f of parsed.frames) {
        if (f.opcode === 8 && f.payload.length >= 2) {
          closeCode = f.payload.readUInt16BE(0);
        }
      }
      resolve({ closeCode, timedOut, frames: parsed.frames, raw: buf });
    };
    const timer = setTimeout(() => {
      socket.destroy();
      finish(true);
    }, timeoutMs);
    socket.on('data', (c) => {
      buf = Buffer.concat([buf, c]);
      const parsed = parseServerFrames(buf);
      if (parsed.frames.some((f) => f.opcode === 8)) {
        closeCode = parsed.frames.find((f) => f.opcode === 8).payload.length >= 2
          ? parsed.frames.find((f) => f.opcode === 8).payload.readUInt16BE(0)
          : null;
        setTimeout(() => {
          try { socket.destroy(); } catch {}
          finish(false);
        }, 20);
      }
    });
    socket.once('close', () => finish(false));
    socket.once('end', () => finish(false));
    socket.once('error', () => finish(false));
  });
}

function waitForOpen(url, options = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, options);
    ws.once('open', () => resolve(ws));
    ws.once('error', reject);
  });
}

function checkHttpAlive(port) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: '/api/status', timeout: 3000 }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
  });
}

async function run() {
  console.log('================================================================');
  console.log(' SOKO STEP 07 WEBSOCKET FRAMING & UPGRADE SECURITY TEST SUITE');
  console.log('================================================================');

  const port = await getFreePort();
  let bridge = await startBridge(port);

  try {
    console.log('\n[Suite 1/4] Pre-upgrade Host / Origin / Duplicate-Header Policy');

    await itAsync('Accepts valid loopback Host headers (127.0.0.1, localhost, [::1]) without Origin', async () => {
      for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]) {
        const res = await rawUpgrade(port, [`Host: ${host}`]);
        assert.strictEqual(res.statusCode, 101, `Expected 101 for Host: ${host}, got ${res.statusCode}`);
        res.socket.destroy();
      }
    });

    await itAsync('Rejects missing, duplicate, foreign, wrong-port, portless, malformed, and LAN Host headers with 400', async () => {
      const badCases = [
        { label: 'missing Host', headers: [] },
        { label: 'duplicate Host', headers: [`Host: 127.0.0.1:${port}`, 'Host: evil.com'] },
        { label: 'foreign Host', headers: [`Host: evil.com:${port}`] },
        { label: 'wrong port', headers: [`Host: 127.0.0.1:${port + 1}`] },
        { label: 'missing port', headers: ['Host: 127.0.0.1'] },
        { label: 'alpha port', headers: ['Host: 127.0.0.1:abc'] },
        { label: 'userinfo trick', headers: [`Host: 127.0.0.1:${port}@evil.com`] },
        { label: 'leading zero port', headers: [`Host: 127.0.0.1:0${port}`] },
        { label: 'LAN IP in loopback-only mode', headers: [`Host: 192.168.1.50:${port}`] },
        { label: 'foreign Host with x-simulate-remote-ip', headers: ['Host: evil.com', 'x-simulate-remote-ip: 192.168.1.99'] },
      ];
      for (const c of badCases) {
        const res = await rawUpgrade(port, c.headers);
        assert.strictEqual(res.statusCode, 400, `${c.label}: expected 400, got ${res.statusCode}`);
        assert.ok(!res.headerText || !res.headerText.includes('evil.com'), `${c.label}: response must not reflect untrusted Host`);
        res.socket.destroy();
      }
    });

    await itAsync('Rejects foreign, null, file:// (on ws://), mixed-scheme, path, dev, and duplicate Origin headers with 403', async () => {
      const badOrigins = [
        { label: 'foreign origin', headers: [`Host: 127.0.0.1:${port}`, 'Origin: https://evil.com'] },
        { label: 'null origin on ws://', headers: [`Host: 127.0.0.1:${port}`, 'Origin: null'] },
        { label: 'file:// origin on ws://', headers: [`Host: 127.0.0.1:${port}`, 'Origin: file://'] },
        { label: 'mixed scheme on ws://', headers: [`Host: 127.0.0.1:${port}`, `Origin: https://127.0.0.1:${port}`] },
        { label: 'wrong localhost port', headers: [`Host: 127.0.0.1:${port}`, 'Origin: http://localhost:5173'] },
        { label: 'trailing slash origin', headers: [`Host: 127.0.0.1:${port}`, `Origin: http://127.0.0.1:${port}/`] },
        { label: 'duplicate Origin', headers: [`Host: 127.0.0.1:${port}`, `Origin: http://127.0.0.1:${port}`, 'Origin: https://evil.com'] },
        { label: 'foreign Origin with x-simulate-remote-ip', headers: [`Host: 127.0.0.1:${port}`, 'Origin: https://evil.com', 'x-simulate-remote-ip: 10.0.0.5'] },
        { label: 'mixed scheme on wss://', useTls: true, headers: [`Host: 127.0.0.1:${port}`, `Origin: http://127.0.0.1:${port}`] },
      ];
      for (const c of badOrigins) {
        const res = await rawUpgrade(port, c.headers, { useTls: Boolean(c.useTls) });
        assert.strictEqual(res.statusCode, 403, `${c.label}: expected 403, got ${res.statusCode}`);
        res.socket.destroy();
      }
    });

    await itAsync('Allows exact bridge origin on ws:// and wss:// (plus Electron file:// on wss:// by default)', async () => {
      const r1 = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`, `Origin: http://127.0.0.1:${port}`]);
      assert.strictEqual(r1.statusCode, 101);
      r1.socket.destroy();

      const r2 = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`, `Origin: https://127.0.0.1:${port}`], { useTls: true });
      assert.strictEqual(r2.statusCode, 101);
      r2.socket.destroy();

      const r3 = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`, 'Origin: file://'], { useTls: true });
      assert.strictEqual(r3.statusCode, 101);
      r3.socket.destroy();

      const r4 = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`, 'Origin: null'], { useTls: true });
      assert.strictEqual(r4.statusCode, 101);
      r4.socket.destroy();
    });

    await itAsync('Rejects legacy Sec-WebSocket-Version: 8 with 400 without leaking pending slots', async () => {
      const key = crypto.randomBytes(16).toString('base64');
      const status = await new Promise((resolve, reject) => {
        const sock = net.connect({ host: '127.0.0.1', port }, () => {
          sock.write([
            'GET / HTTP/1.1',
            `Host: 127.0.0.1:${port}`,
            'Upgrade: websocket',
            'Connection: Upgrade',
            `Sec-WebSocket-Key: ${key}`,
            'Sec-WebSocket-Version: 8',
            '',
            '',
          ].join('\r\n'));
        });
        let rx = '';
        sock.on('data', (c) => {
          rx += c.toString('utf8');
          const m = rx.match(/^HTTP\/1\.[01]\s+(\d{3})/);
          if (m) { sock.destroy(); resolve(Number(m[1])); }
        });
        sock.on('error', reject);
      });
      assert.strictEqual(status, 400);
    });

    console.log('\n[Suite 2/4] RFC 6455 Framing, Fragmentation, Ping/Pong & Hostile Inputs');

    await itAsync('Reassembles split byte-by-byte upgrade and coalesced masked frames (including trailing head bytes)', async () => {
      const pingPkt = Buffer.from(JSON.stringify({ magic: 'SK', version: 1, packetId: 101, timestamp: Date.now(), packetType: 'HEARTBEAT_PING', payload: {} }));
      const up = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`], {
        byteByByte: true,
        extraAfterUpgrade: buildClientFrame(pingPkt),
      });
      assert.strictEqual(up.statusCode, 101);

      let buf = Buffer.from(up.head);
      const gotPong = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Timeout waiting for HEARTBEAT_PONG')), 3000);
        const scan = () => {
          const parsed = parseServerFrames(buf);
          buf = parsed.rest;
          for (const f of parsed.frames) {
            if (f.opcode === 1) {
              try {
                const pkt = JSON.parse(f.payload.toString('utf8'));
                if (pkt.packetType === 'HEARTBEAT_PONG') {
                  clearTimeout(timer);
                  resolve(pkt);
                }
              } catch {}
            }
          }
        };
        scan();
        up.socket.on('data', (c) => {
          buf = Buffer.concat([buf, c]);
          scan();
        });
      });
      assert.strictEqual(gotPong.packetType, 'HEARTBEAT_PONG');
      up.socket.destroy();
    });

    await itAsync('Reassembles multi-frame fragmented text messages', async () => {
      const up = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`]);
      assert.strictEqual(up.statusCode, 101);
      const json = JSON.stringify({ magic: 'SK', version: 1, packetId: 202, timestamp: Date.now(), packetType: 'HEARTBEAT_PING', payload: {} });
      const data = Buffer.from(json, 'utf8');
      const mid = Math.floor(data.length / 2);
      const f1 = buildClientFrame(data.subarray(0, mid), { fin: false, opcode: 1 });
      const f2 = buildClientFrame(data.subarray(mid), { fin: true, opcode: 0 });
      up.socket.write(Buffer.concat([f1, f2]));

      let buf = Buffer.from(up.head);
      const gotPong = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Timeout waiting for fragmented HEARTBEAT_PONG')), 3000);
        const scan = () => {
          const parsed = parseServerFrames(buf);
          buf = parsed.rest;
          for (const f of parsed.frames) {
            if (f.opcode === 1) {
              try {
                const pkt = JSON.parse(f.payload.toString('utf8'));
                if (pkt.packetType === 'HEARTBEAT_PONG') {
                  clearTimeout(timer);
                  resolve(pkt);
                }
              } catch {}
            }
          }
        };
        scan();
        up.socket.on('data', (c) => {
          buf = Buffer.concat([buf, c]);
          scan();
        });
      });
      assert.strictEqual(gotPong.packetType, 'HEARTBEAT_PONG');
      up.socket.destroy();
    });

    await itAsync('Responds to RFC 6455 Ping frames with Pong carrying identical payload', async () => {
      const ws = await waitForOpen(`ws://127.0.0.1:${port}`);
      const pongPayload = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Timeout waiting for Pong')), 3000);
        ws.once('pong', (data) => {
          clearTimeout(timer);
          resolve(data.toString('utf8'));
        });
        ws.ping('soko-ping-check');
      });
      assert.strictEqual(pongPayload, 'soko-ping-check');
      ws.close();
    });

    await itAsync('Rejects unmasked, invalid-opcode, RSV-set, fragmented/oversized control, binary, and invalid UTF-8 frames', async () => {
      const cases = [
        { label: 'unmasked frame', frame: buildClientFrame(Buffer.from('{}'), { masked: false }), expected: [1002] },
        { label: 'invalid opcode 0x3', frame: buildClientFrame(Buffer.from('hi'), { opcode: 3 }), expected: [1002] },
        { label: 'RSV1 set', frame: buildClientFrame(Buffer.from('hi'), { rsv: 0x40 }), expected: [1002] },
        { label: 'fragmented ping', frame: buildClientFrame(Buffer.from('x'), { fin: false, opcode: 9 }), expected: [1002] },
        { label: 'oversized ping (126B)', frame: buildClientFrame(Buffer.alloc(126, 0x41), { opcode: 9 }), expected: [1002] },
        { label: 'binary frame', frame: buildClientFrame(Buffer.from([1, 2, 3]), { opcode: 2 }), expected: [1003] },
        { label: 'invalid UTF-8 text', frame: buildClientFrame(Buffer.from([0xff, 0xfe, 0xfd]), { opcode: 1 }), expected: [1007] },
      ];
      for (const c of cases) {
        const up = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`]);
        assert.strictEqual(up.statusCode, 101);
        const closePromise = waitForClose(up.socket, 3000);
        up.socket.write(c.frame);
        const res = await closePromise;
        assert.ok(c.expected.includes(res.closeCode), `${c.label}: expected close ${c.expected}, got ${res.closeCode}`);
      }
      assert.strictEqual(await checkHttpAlive(port), 200);
    });

    await itAsync('Enforces 256 KiB payload bound (accepts exact 256 KiB, rejects 256 KiB + 1 with 1009)', async () => {
      const exactWs = await waitForOpen(`ws://127.0.0.1:${port}`);
      const base = { magic: 'SK', version: 1, packetId: 303, timestamp: Date.now(), packetType: 'HEARTBEAT_PING', payload: { pad: '' } };
      const overhead = Buffer.byteLength(JSON.stringify(base), 'utf8');
      base.payload.pad = 'a'.repeat(256 * 1024 - overhead);
      const exactStr = JSON.stringify(base);
      assert.strictEqual(Buffer.byteLength(exactStr, 'utf8'), 256 * 1024);

      const gotPong = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Exact 256 KiB message did not elicit HEARTBEAT_PONG')), 3000);
        exactWs.on('message', (d) => {
          try {
            const p = JSON.parse(d.toString('utf8'));
            if (p.packetType === 'HEARTBEAT_PONG') {
              clearTimeout(timer);
              resolve(p);
            }
          } catch {}
        });
        exactWs.send(exactStr);
      });
      assert.strictEqual(gotPong.packetType, 'HEARTBEAT_PONG');
      exactWs.close();

      // Now 256 KiB + 1 byte must be rejected with 1009
      const overWs = await waitForOpen(`ws://127.0.0.1:${port}`);
      const closeCode = await new Promise((resolve) => {
        overWs.once('close', (code) => resolve(code));
        overWs.send('b'.repeat(256 * 1024 + 1));
      });
      assert.strictEqual(closeCode, 1009, `Expected 1009 for 256 KiB + 1, got ${closeCode}`);
      assert.strictEqual(await checkHttpAlive(port), 200);
    });

    await itAsync('Rejects oversized fragmented text messages (> 256 KiB) with 1009', async () => {
      const up = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`]);
      assert.strictEqual(up.statusCode, 101);
      const closePromise = waitForClose(up.socket, 3000);
      up.socket.write(buildClientFrame(Buffer.alloc(140 * 1024, 0x61), { fin: false, opcode: 1 }));
      up.socket.write(buildClientFrame(Buffer.alloc(120 * 1024, 0x62), { fin: true, opcode: 0 }));
      const res = await closePromise;
      assert.strictEqual(res.timedOut, false, 'Oversized fragmented message must close cleanly');
      assert.strictEqual(res.closeCode, 1009);
      assert.strictEqual(await checkHttpAlive(port), 200);
    });

    await itAsync('Closes connection on random fuzz bytes and enforces maxPendingAutoPongs=16 (CVE-2026-140009)', async () => {
      // Fuzz bytes: server must actively close before timeout
      const fuzzUp = await rawUpgrade(port, [`Host: 127.0.0.1:${port}`]);
      assert.strictEqual(fuzzUp.statusCode, 101);
      const fuzzDone = waitForClose(fuzzUp.socket, 3000);
      // Guarantee first byte violates masking/reserved/opcode invariants reliably
      fuzzUp.socket.write(Buffer.concat([Buffer.from([0x73, 0x00]), crypto.randomBytes(254)]));
      const fuzzRes = await fuzzDone;
      assert.strictEqual(fuzzRes.timedOut, false, 'Server must close fuzzing connection before timeout');

      // Direct CVE-2026-140009 regression: ws@8.23.4 terminates when pending auto-pongs exceed 16
      const { Duplex } = require('stream');
      const mockWss = new WebSocketServer({ noServer: true, maxPendingAutoPongs: 16, perMessageDeflate: false });
      const terminated = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('maxPendingAutoPongs did not terminate stalled peer')), 2000);
        const fakeSocket = new Duplex({
          read() {},
          write(chunk, enc, cb) {
            // Deliberately hold write callbacks open to simulate stalled peer not draining Pongs
            void chunk; void enc; void cb;
          },
        });
        fakeSocket.setTimeout = () => fakeSocket;
        fakeSocket.setNoDelay = () => fakeSocket;
        const key = crypto.randomBytes(16).toString('base64');
        const req = {
          headers: { upgrade: 'websocket', connection: 'Upgrade', 'sec-websocket-key': key, 'sec-websocket-version': '13' },
          method: 'GET',
        };
        mockWss.handleUpgrade(req, fakeSocket, Buffer.alloc(0), (ws) => {
          ws.on('error', () => {});
          ws.once('close', () => {
            clearTimeout(timer);
            resolve(true);
          });
          // Send 18 masked ping frames; bound of 16 must close/terminate socket
          const pingFrame = buildClientFrame(Buffer.from('p'), { opcode: 9 });
          fakeSocket.push(Buffer.concat(Array.from({ length: 18 }, () => pingFrame)));
        });
      });
      assert.strictEqual(terminated, true);
      mockWss.close();

      assert.strictEqual(await checkHttpAlive(port), 200);
      const healthy = await waitForOpen(`ws://127.0.0.1:${port}`);
      healthy.close();
    });

    console.log('\n[Suite 3/4] Shared Connection Limits & Stalled Socket Cleanup');

    await itAsync('Enforces global 16-connection cap across ws:// and wss:// even with varied x-simulate-remote-ip', async () => {
      const clients = [];
      try {
        for (let i = 0; i < 16; i++) {
          const useTls = i % 2 === 1;
          const ws = await waitForOpen(`${useTls ? 'wss' : 'ws'}://127.0.0.1:${port}`, {
            rejectUnauthorized: false,
            headers: { 'x-simulate-remote-ip': `10.10.0.${i + 1}` },
          });
          clients.push(ws);
        }

        const rejected = await rawUpgrade(port, [
          `Host: 127.0.0.1:${port}`,
          'x-simulate-remote-ip: 10.10.99.99',
        ]);
        assert.strictEqual(rejected.statusCode, 503, `Expected 503 for 17th WS client, got ${rejected.statusCode}`);
        rejected.socket.destroy();

        // Closing one client frees a slot immediately
        const first = clients.pop();
        await new Promise((r) => { first.once('close', r); first.close(); });
        await new Promise((r) => setTimeout(r, 80));

        const replacement = await waitForOpen(`ws://127.0.0.1:${port}`);
        clients.push(replacement);
      } finally {
        for (const ws of clients) {
          try { ws.terminate(); } catch {}
        }
        await new Promise((r) => setTimeout(r, 80));
      }
    });

    await itAsync('Destroys stalled 0-byte socket via TlsEngine.multiplexSocket first-byte timeout', async () => {
      const engine = new TlsEngine({ configDir: TEMP_DIR });
      const dummyHttp = http.createServer();
      const dummyHttps = http.createServer();
      const srv = net.createServer((s) => engine.multiplexSocket(s, dummyHttp, dummyHttps, { firstByteTimeoutMs: 120 }));
      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      const { port: p } = srv.address();
      try {
        const closed = await new Promise((resolve) => {
          const start = Date.now();
          const sock = net.connect(p, '127.0.0.1');
          sock.once('close', () => resolve(Date.now() - start));
          sock.on('error', () => {});
        });
        assert.ok(closed >= 80 && closed < 2000, `Expected timeout close ~120ms, got ${closed}ms`);
      } finally {
        srv.close();
      }
    });

    console.log('\n[Suite 4/4] Opt-Out Electron file:// Origin Gate & PORT=0 Ephemeral Startup');

    await stopBridge(bridge);
    bridge = null;
    const strictPort = await getFreePort();
    bridge = await startBridge(strictPort, { SOKO_ALLOW_ELECTRON_FILE_ORIGIN: '0' });

    await itAsync('Rejects file:// and null Origin on wss:// when SOKO_ALLOW_ELECTRON_FILE_ORIGIN=0', async () => {
      for (const origin of ['file://', 'null']) {
        const res = await rawUpgrade(strictPort, [`Host: 127.0.0.1:${strictPort}`, `Origin: ${origin}`], { useTls: true });
        assert.strictEqual(res.statusCode, 403, `Expected 403 for ${origin} on wss://, got ${res.statusCode}`);
        res.socket.destroy();
      }
    });

    await stopBridge(bridge);
    bridge = null;
    await itAsync('Supports PORT=0 ephemeral port binding and strict Host matching on assigned port', async () => {
      const ephProc = spawn(process.execPath, [BRIDGE_SCRIPT], {
        env: {
          ...process.env,
          PORT: '0',
          SOKO_CONFIG_DIR: TEMP_DIR,
          SOKO_DISABLE_MUSIC_CONNECTOR: '1',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      try {
        const assignedPort = await new Promise((resolve, reject) => {
          let out = '';
          const timer = setTimeout(() => reject(new Error(`PORT=0 startup timeout\n${out}`)), 10000);
          const onData = (c) => {
            out += c.toString('utf8');
            const m = out.match(/Soko Universal Connection Bridge running on port (\d+)/);
            if (m) { clearTimeout(timer); resolve(Number(m[1])); }
          };
          ephProc.stdout.on('data', onData);
          ephProc.stderr.on('data', onData);
        });
        assert.ok(assignedPort > 0 && assignedPort <= 65535);
        const up = await rawUpgrade(assignedPort, [`Host: 127.0.0.1:${assignedPort}`]);
        assert.strictEqual(up.statusCode, 101);
        up.socket.destroy();
      } finally {
        await stopBridge(ephProc);
      }
    });

    console.log('\n================================================================');
    console.log(` RESULTS: ${passed} / ${total} Step 07 WS security tests passed (100%)`);
    console.log('================================================================');
  } finally {
    await stopBridge(bridge);
    fs.rmSync(TEMP_DIR, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
