#!/usr/bin/env node
/**
 * Step 10 — Transfer isolation, safe finalization, symlink defense, and
 * device-owned cancellation test suite (S-03 / B-01).
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { WebSocket } = require('ws');

const {
  buildCollisionCandidateName,
  finalizeUploadedFileSafe,
  cleanupOrphanedUploadTemps,
} = require('../scripts/upload_policy');

const BRIDGE_SCRIPT = path.resolve(__dirname, '../scripts/soko_bridge.js');
const TEMP_CONFIG = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-iso-cfg-'));
const TEMP_TRANSFERS = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-iso-dir-'));
const TEMP_OUTSIDE = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-iso-out-'));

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

function startBridge(port, transfersDir = TEMP_TRANSFERS, extraEnv = {}) {
  const proc = spawn(process.execPath, [BRIDGE_SCRIPT], {
    env: {
      ...process.env,
      PORT: String(port),
      SOKO_CONFIG_DIR: TEMP_CONFIG,
      SOKO_TRANSFERS_DIR: transfersDir,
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
        reject(new Error(`Bridge startup timeout\n${out}`));
      }
    }, 10000);
    const onData = (c) => {
      out += c.toString('utf8');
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
        reject(new Error(`Bridge exited early (${code})\n${out}`));
      }
    });
  });
}

function stopBridge(proc, signal = 'SIGTERM') {
  return new Promise((resolve) => {
    if (!proc || proc.exitCode !== null) return resolve();
    const timer = setTimeout(() => {
      try { proc.kill('SIGKILL'); } catch {}
      resolve();
    }, 2500);
    proc.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    try { proc.kill(signal); } catch {}
  });
}

function httpJson(port, method, route, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? Buffer.from(JSON.stringify(body), 'utf8') : null;
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: route,
      headers: {
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}),
        ...headers,
      },
    }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(raw); } catch {}
        resolve({ status: res.statusCode, body: json, raw });
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function httpGetRaw(port, route, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'GET', path: route, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.end();
  });
}

function connectClient(port, simIp = null) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`, { headers: simIp ? { 'x-simulate-remote-ip': simIp } : {} });
    const queue = [];
    const waiters = [];
    ws.on('message', (d) => {
      let pkt;
      try { pkt = JSON.parse(d.toString('utf8')); } catch { return; }
      const idx = waiters.findIndex((w) => w.type === pkt.packetType);
      if (idx !== -1) {
        const [w] = waiters.splice(idx, 1);
        w.resolve(pkt);
      } else {
        queue.push(pkt);
      }
    });
    const waitFor = (type, timeoutMs = 3000) => {
      const idx = queue.findIndex((p) => p.packetType === type);
      if (idx !== -1) return Promise.resolve(queue.splice(idx, 1)[0]);
      return new Promise((resW, rejW) => {
        const waiter = { type, resolve: (p) => { clearTimeout(timer); resW(p); } };
        const timer = setTimeout(() => {
          const wIdx = waiters.indexOf(waiter);
          if (wIdx !== -1) waiters.splice(wIdx, 1);
          rejW(new Error(`Timeout waiting for ${type}`));
        }, timeoutMs);
        waiters.push(waiter);
      });
    };
    const send = (pkt) => ws.send(JSON.stringify(pkt));
    const close = () => new Promise((r) => {
      if (ws.readyState === WebSocket.CLOSED) return r();
      ws.once('close', r);
      ws.terminate();
    });
    ws.once('open', () => resolve({ ws, waitFor, send, close, queue }));
    ws.once('error', reject);
  });
}

async function pairDevice(port, desktop, devId, devName, simIp) {
  const pinRes = await httpJson(port, 'GET', '/api/devices/pending-pin');
  const client = await connectClient(port, simIp);
  await client.waitFor('BRIDGE_STATUS');
  client.send({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'PAIR_REQUEST',
    payload: { deviceId: devId, deviceName: devName, model: 'TestPhone', pin: pinRes.body.pin },
  });
  await desktop.waitFor('PAIR_REQUEST_PENDING');
  desktop.send({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'PAIR_DECISION',
    payload: { deviceId: devId, approved: true },
  });
  const confirm = await client.waitFor('PAIR_CONFIRM');
  return {
    client,
    deviceId: devId,
    token: confirm.payload.token,
    simIp,
    headers: { 'Authorization': `Bearer ${confirm.payload.token}`, 'x-simulate-remote-ip': simIp },
  };
}

function startSlowUpload(port, filename, body, headers, delayMs = 180) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256').update(body).digest('hex');
    const half = Math.max(1, Math.floor(body.length / 2));
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'POST',
      path: `/api/upload?filename=${encodeURIComponent(filename)}&sha256=${hash}`,
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Length': body.length,
        ...headers,
      },
    }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(raw); } catch {}
        resolve({ status: res.statusCode, body: json, raw });
      });
    });
    req.on('error', reject);
    req.write(body.subarray(0, half));
    setTimeout(() => {
      if (!req.destroyed && !req.writableEnded) {
        req.write(body.subarray(half));
        req.end();
      }
    }, delayMs);
  });
}

function listTempFiles(dir) {
  return fs.readdirSync(dir).filter((f) => f.endsWith('.part') || f.startsWith('.soko-tmp-'));
}

async function run() {
  console.log('================================================================');
  console.log(' SOKO STEP 10 TRANSFER ISOLATION & SAFE FINALIZATION SUITE');
  console.log('================================================================');

  await itAsync('Collision helper keeps names regex-safe, handles extensionless & NAME_MAX truncation', () => {
    assert.strictEqual(buildCollisionCandidateName('report.pdf', 0), 'report.pdf');
    assert.strictEqual(buildCollisionCandidateName('report.pdf', 1), 'report-1.pdf');
    assert.strictEqual(buildCollisionCandidateName('README', 2), 'README-2');
    assert.strictEqual(buildCollisionCandidateName('doc.txt', '00000000'), 'doc-00000000.txt');
    const longName = `${'a'.repeat(245)}.bin`;
    const cand = buildCollisionCandidateName(longName, 99);
    assert.ok(Buffer.byteLength(cand, 'utf8') <= 240);
    assert.ok(cand.endsWith('-99.bin'));
  });

  await itAsync('finalizeUploadedFileSafe falls back to COPYFILE_EXCL when linkSync returns EXDEV/ENOTSUP', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-fallback-'));
    try {
      const part = path.join(dir, '.soko-tmp-fb1.part');
      fs.writeFileSync(part, 'payload-fallback', { mode: 0o600 });
      fs.writeFileSync(path.join(dir, 'doc.txt'), 'original');
      const fakeFs = {
        ...fs,
        linkSync: () => {
          const e = new Error('EXDEV');
          e.code = 'EXDEV';
          throw e;
        },
      };
      const out = finalizeUploadedFileSafe(part, dir, 'doc.txt', { fsImpl: fakeFs });
      assert.strictEqual(out.finalFilename, 'doc-1.txt');
      assert.strictEqual(out.collided, true);
      assert.strictEqual(fs.readFileSync(path.join(dir, 'doc.txt'), 'utf8'), 'original');
      assert.strictEqual(fs.readFileSync(path.join(dir, 'doc-1.txt'), 'utf8'), 'payload-fallback');
      assert.strictEqual(fs.existsSync(part), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  // Pre-seed startup orphan cleanup fixtures
  const outsideSecret = path.join(TEMP_OUTSIDE, 'secret.txt');
  fs.writeFileSync(outsideSecret, 'TOP-SECRET');
  fs.writeFileSync(path.join(TEMP_TRANSFERS, '.soko-tmp-stale-old.part'), 'stale');
  fs.writeFileSync(path.join(TEMP_TRANSFERS, 'user-download.part'), 'keep-me');
  fs.symlinkSync(outsideSecret, path.join(TEMP_TRANSFERS, '.soko-tmp-link.part'));

  const port = await getFreePort();
  let bridge = await startBridge(port);

  try {
    await itAsync('Startup cleans only orphaned .soko-tmp-*.part regular files (preserves symlinks and user .part)', () => {
      assert.strictEqual(fs.existsSync(path.join(TEMP_TRANSFERS, '.soko-tmp-stale-old.part')), false);
      assert.strictEqual(fs.existsSync(path.join(TEMP_TRANSFERS, 'user-download.part')), true);
      assert.strictEqual(fs.readFileSync(outsideSecret, 'utf8'), 'TOP-SECRET');
      // Remove test symlink fixture now
      fs.unlinkSync(path.join(TEMP_TRANSFERS, '.soko-tmp-link.part'));
      fs.unlinkSync(path.join(TEMP_TRANSFERS, 'user-download.part'));
    });

    const desktop = await connectClient(port);
    await desktop.waitFor('BRIDGE_STATUS');
    const devA = await pairDevice(port, desktop, 'dev-iso-a', 'Phone A', '192.168.70.10');
    const devB = await pairDevice(port, desktop, 'dev-iso-b', 'Phone B', '192.168.70.20');
    for (const dev of [devA, devB]) {
      const scopeRes = await httpJson(port, 'POST', '/api/devices/scopes', {
        deviceId: dev.deviceId,
        scopes: ['device.read', 'telemetry.read', 'auth.refresh', 'files.write', 'files.read'],
      });
      assert.strictEqual(scopeRes.status, 200);
    }

    await itAsync('Two remote devices upload concurrently with the SAME filename without overwriting each other', async () => {
      const bodyA = Buffer.from('A'.repeat(256));
      const bodyB = Buffer.from('B'.repeat(256));
      const [resA, resB] = await Promise.all([
        startSlowUpload(port, 'shared.bin', bodyA, devA.headers, 120),
        startSlowUpload(port, 'shared.bin', bodyB, devB.headers, 120),
      ]);
      assert.strictEqual(resA.status, 200);
      assert.strictEqual(resB.status, 200);
      assert.notStrictEqual(resA.body.filename, resB.body.filename);
      assert.deepStrictEqual(
        [resA.body.filename, resB.body.filename].sort(),
        ['shared-1.bin', 'shared.bin']
      );
      assert.strictEqual(resA.body.id !== resB.body.id, true);
      assert.deepStrictEqual(listTempFiles(TEMP_TRANSFERS), []);

      // Both returned filenames must be downloadable cleanly via /transfers/<name>
      const dlA = await httpGetRaw(port, `/transfers/${resA.body.filename}`, devA.headers);
      const dlB = await httpGetRaw(port, `/transfers/${resB.body.filename}`, devB.headers);
      assert.strictEqual(dlA.status, 200);
      assert.strictEqual(dlB.status, 200);
      assert.ok(dlA.body.equals(bodyA));
      assert.ok(dlB.body.equals(bodyB));

      // Finalized files must be non-executable (0644 on POSIX)
      const statA = fs.lstatSync(path.join(TEMP_TRANSFERS, resA.body.filename));
      assert.strictEqual(statA.mode & 0o111, 0);
    });

    await itAsync('Blocks wrong-device REST 403, wrong-device WS SECURITY_ALERT, unauth WS FILE_CANCEL, and ambiguous loopback 409', async () => {
      const bodyA = Buffer.from('X'.repeat(512));
      const bodyB = Buffer.from('Y'.repeat(512));
      desktop.queue.length = 0;

      const pA = startSlowUpload(port, 'cancel-a.bin', bodyA, devA.headers, 400);
      const pB = startSlowUpload(port, 'cancel-b.bin', bodyB, devB.headers, 400);
      await new Promise((r) => setTimeout(r, 60));

      const offers = desktop.queue.filter((p) => p.packetType === 'FILE_OFFER');
      const offerA = offers.find((o) => o.payload.filename === 'cancel-a.bin');
      const offerB = offers.find((o) => o.payload.filename === 'cancel-b.bin');
      assert.ok(offerA && offerB, 'Expected FILE_OFFER for both concurrent uploads');
      const idA = offerA.payload.id;
      const idB = offerB.payload.id;

      // In-flight temp files must be mode 0600 on POSIX
      const tmpNames = listTempFiles(TEMP_TRANSFERS);
      assert.strictEqual(tmpNames.length, 2);
      for (const tf of tmpNames) {
        assert.strictEqual(fs.lstatSync(path.join(TEMP_TRANSFERS, tf)).mode & 0o777, 0o600);
      }

      // Wrong-device REST cancel -> 403
      const wrongRest = await httpJson(port, 'POST', '/api/transfer/cancel', { transferId: idA }, devB.headers);
      assert.strictEqual(wrongRest.status, 403);
      assert.strictEqual(wrongRest.body.code, 'FORBIDDEN_TRANSFER_OWNER');

      // Wrong-device WS FILE_CANCEL -> SECURITY_ALERT
      devB.client.send({
        magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
        packetType: 'FILE_CANCEL', payload: { transferId: idA },
      });
      const devBAlert = await devB.client.waitFor('SECURITY_ALERT');
      assert.strictEqual(devBAlert.payload.status, 'forbidden');

      // Unauthorized WS FILE_CANCEL -> SECURITY_ALERT
      const unauth = await connectClient(port, '192.168.70.99');
      await unauth.waitFor('BRIDGE_STATUS');
      unauth.send({
        magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
        packetType: 'FILE_CANCEL', payload: { transferId: idA },
      });
      const unauthAlert = await unauth.waitFor('SECURITY_ALERT');
      assert.strictEqual(unauthAlert.payload.status, 'unauthorized');
      await unauth.close();

      // Ambiguous loopback cancel (no transferId while 2 uploads active) -> 409
      const ambig = await httpJson(port, 'POST', '/api/transfer/cancel');
      assert.strictEqual(ambig.status, 409);
      assert.strictEqual(ambig.body.code, 'TRANSFER_ID_REQUIRED');

      const [rA, rB] = await Promise.all([pA, pB]);
      assert.strictEqual(rA.status, 200, 'DevA upload must survive unauthorized/wrong-device cancels');
      assert.strictEqual(rB.status, 200, 'DevB upload must survive ambiguous loopback cancel');
      assert.deepStrictEqual(listTempFiles(TEMP_TRANSFERS), []);
      assert.ok(idA && idB && idA !== idB);
    });

    await itAsync('Defends against planted symlinks, dangling symlinks, .part/trailing-dot/DOS filenames, and malformed URLs', async () => {
      const danglingTarget = path.join(TEMP_OUTSIDE, 'must-not-exist.txt');
      fs.symlinkSync(outsideSecret, path.join(TEMP_TRANSFERS, 'victim.bin'));
      fs.symlinkSync(danglingTarget, path.join(TEMP_TRANSFERS, 'dangling.bin'));

      // Upload colliding with symlink and dangling symlink must NOT overwrite or follow
      const rV = await httpJson(port, 'GET', '/api/transfers');
      assert.strictEqual(rV.status, 200);
      assert.strictEqual(rV.body.files.some((f) => f.filename === 'victim.bin' || f.filename === 'dangling.bin'), false);

      // Downloading planted symlink must return 404
      const dlSym = await httpGetRaw(port, '/transfers/victim.bin');
      assert.strictEqual(dlSym.status, 404);

      // Malformed percent-encoding must return 400 (no server crash)
      const badEnc = await httpGetRaw(port, '/transfers/%E0%A4%A');
      assert.strictEqual(badEnc.status, 400);

      const upV = await startSlowUpload(port, 'victim.bin', Buffer.from('safe-data'), devA.headers, 10);
      assert.strictEqual(upV.status, 200);
      assert.strictEqual(upV.body.filename, 'victim-1.bin');
      assert.strictEqual(fs.readFileSync(outsideSecret, 'utf8'), 'TOP-SECRET');

      const upD = await startSlowUpload(port, 'dangling.bin', Buffer.from('safe-dangling'), devB.headers, 10);
      assert.strictEqual(upD.status, 200);
      assert.strictEqual(upD.body.filename, 'dangling-1.bin');
      assert.strictEqual(fs.existsSync(danglingTarget), false);

      // Filename rejections
      for (const badName of ['foo.part', 'a$.part', 'CON.txt', 'nul.bin', '.hidden', '.soko-tmp-1.part']) {
        const res = await startSlowUpload(port, badName, Buffer.from('x'), devA.headers, 5);
        assert.strictEqual(res.status, 400, `Expected 400 for ${badName}, got ${res.status}`);
      }

      // Trailing dot sanitized cleanly (foo.bin. -> foo.bin)
      const td = await startSlowUpload(port, 'trail.bin.', Buffer.from('dot'), devA.headers, 5);
      assert.strictEqual(td.status, 200);
      assert.strictEqual(td.body.filename, 'trail.bin');

      fs.unlinkSync(path.join(TEMP_TRANSFERS, 'victim.bin'));
      fs.unlinkSync(path.join(TEMP_TRANSFERS, 'dangling.bin'));
    });

    await itAsync('Cleans up in-flight temp files on SIGTERM shutdown', async () => {
      const sock = net.connect({ host: '127.0.0.1', port }, () => {
        sock.write(`POST /api/upload?filename=shutdown.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 500\r\nConnection: close\r\n\r\npartial`);
      });
      sock.on('error', () => {});
      await new Promise((r) => setTimeout(r, 120));
      assert.strictEqual(listTempFiles(TEMP_TRANSFERS).length, 1);

      await stopBridge(bridge, 'SIGTERM');
      bridge = null;
      sock.destroy();
      assert.deepStrictEqual(listTempFiles(TEMP_TRANSFERS), []);
    });

    await itAsync('Rejects symlinked TRANSFERS_DIR cleanly without writing outside', async () => {
      const symDir = path.join(TEMP_OUTSIDE, 'sym-transfers');
      fs.symlinkSync(TEMP_OUTSIDE, symDir);
      const symPort = await getFreePort();
      const symBridge = await startBridge(symPort, symDir);
      try {
        const res = await startSlowUpload(symPort, 'escape.bin', Buffer.from('nope'), {}, 5);
        assert.strictEqual(res.status, 500);
        assert.strictEqual(res.body.code, 'UNSAFE_TRANSFERS_DIR');
        assert.strictEqual(fs.existsSync(path.join(TEMP_OUTSIDE, 'escape.bin')), false);

        const listRes = await httpJson(symPort, 'GET', '/api/transfers');
        assert.strictEqual(listRes.status, 500);
        assert.strictEqual(listRes.body.code, 'UNSAFE_TRANSFERS_DIR');

        const openRes = await httpJson(symPort, 'POST', '/api/transfers/open', { action: 'folder', dryRun: true });
        assert.strictEqual(openRes.status, 500);
      } finally {
        await stopBridge(symBridge);
      }
    });

    console.log('\n================================================================');
    console.log(` RESULTS: ${passed} / ${total} Step 10 transfer isolation tests passed (100%)`);
    console.log('================================================================');
  } finally {
    await stopBridge(bridge);
    fs.rmSync(TEMP_CONFIG, { recursive: true, force: true });
    fs.rmSync(TEMP_TRANSFERS, { recursive: true, force: true });
    fs.rmSync(TEMP_OUTSIDE, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
