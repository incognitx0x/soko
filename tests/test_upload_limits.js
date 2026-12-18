#!/usr/bin/env node
/**
 * Step 09 — Upload resource bounds & admission adversarial test suite (S-03).
 * Tests pure policy helpers and real HTTP/TCP/WebSocket uploads against an
 * isolated bridge instance on disposable loopback ports and temp directories.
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
  HARD_LIMITS,
  resolveUploadPolicy,
  parseStrictContentLength,
  validateUploadSha256,
  compareSha256TimingSafe,
  createUploadAdmissionController,
} = require('../scripts/upload_policy');

const BRIDGE_SCRIPT = path.resolve(__dirname, '../scripts/soko_bridge.js');
const TEMP_CONFIG = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-upload-cfg-'));
const TEMP_TRANSFERS = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-upload-dir-'));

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
      SOKO_CONFIG_DIR: TEMP_CONFIG,
      SOKO_TRANSFERS_DIR: TEMP_TRANSFERS,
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

function rawHttp(port, requestText, bodyBuf = null) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: '127.0.0.1', port }, () => {
      sock.write(requestText);
      if (bodyBuf && bodyBuf.length) sock.write(bodyBuf);
    });
    let raw = '';
    const timer = setTimeout(() => {
      sock.destroy();
      resolve({ raw, status: 0, timedOut: true });
    }, 3000);
    sock.on('data', (c) => (raw += c.toString('utf8')));
    sock.on('close', () => {
      clearTimeout(timer);
      const m = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
      resolve({ raw, status: m ? Number(m[1]) : 0, timedOut: false });
    });
    sock.on('error', () => {
      clearTimeout(timer);
      const m = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
      resolve({ raw, status: m ? Number(m[1]) : 0, timedOut: false });
    });
  });
}

function uploadRequest(port, { method = 'POST', filename, body, headers = {}, query = '' }) {
  return new Promise((resolve, reject) => {
    const q = query ? `&${query}` : '';
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: `/api/upload?filename=${encodeURIComponent(filename)}${q}`,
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
    if (body.length) req.write(body);
    req.end();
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

async function run() {
  console.log('================================================================');
  console.log(' SOKO STEP 09 UPLOAD RESOURCE BOUNDS TEST SUITE (S-03)');
  console.log('================================================================');

  console.log('\n[Suite 1/3] Pure Upload Policy & Admission Controller Unit Tests');

  await itAsync('Clamps env overrides strictly downward and never above hard policy maxima', () => {
    const clamped = resolveUploadPolicy({
      SOKO_UPLOAD_MAX_BYTES: '999999999999',
      SOKO_UPLOAD_DAILY_QUOTA_BYTES: '9999999999999',
      SOKO_UPLOAD_IDLE_TIMEOUT_MS: '999999',
    });
    assert.strictEqual(clamped.maxUploadBytes, HARD_LIMITS.MAX_UPLOAD_BYTES);
    assert.strictEqual(clamped.maxDailyBytesPerDevice, HARD_LIMITS.MAX_DAILY_UPLOAD_BYTES_PER_DEVICE);
    assert.strictEqual(clamped.idleTimeoutMs, HARD_LIMITS.UPLOAD_IDLE_TIMEOUT_MS);

    const lowered = resolveUploadPolicy({
      SOKO_UPLOAD_MAX_BYTES: '1024',
      SOKO_UPLOAD_DAILY_QUOTA_BYTES: '4096',
      SOKO_UPLOAD_IDLE_TIMEOUT_MS: '250',
    });
    assert.strictEqual(lowered.maxUploadBytes, 1024);
    assert.strictEqual(lowered.maxDailyBytesPerDevice, 4096);
    assert.strictEqual(lowered.idleTimeoutMs, 250);

    // Invalid values fall back safely to hard cap
    const bad = resolveUploadPolicy({ SOKO_UPLOAD_MAX_BYTES: '-5', SOKO_UPLOAD_IDLE_TIMEOUT_MS: 'abc' });
    assert.strictEqual(bad.maxUploadBytes, HARD_LIMITS.MAX_UPLOAD_BYTES);
    assert.strictEqual(bad.idleTimeoutMs, HARD_LIMITS.UPLOAD_IDLE_TIMEOUT_MS);
  });

  await itAsync('Validates Content-Length, Transfer-Encoding, duplicates, SHA-256 format, and timing-safe compare', () => {
    assert.strictEqual(parseStrictContentLength({ rawHeaders: ['Content-Length', '100'] }, 200).length, 100);
    assert.strictEqual(parseStrictContentLength({ rawHeaders: [] }, 200).status, 411);
    assert.strictEqual(parseStrictContentLength({ rawHeaders: ['Transfer-Encoding', 'chunked'] }, 200).status, 411);
    assert.strictEqual(parseStrictContentLength({ rawHeaders: ['Transfer-Encoding', 'chunked', 'Content-Length', '10'] }, 200).status, 400);
    assert.strictEqual(parseStrictContentLength({ rawHeaders: ['Content-Length', '10', 'Content-Length', '10'] }, 200).status, 400);
    assert.strictEqual(parseStrictContentLength({ rawHeaders: ['Content-Length', '10abc'] }, 200).status, 400);
    assert.strictEqual(parseStrictContentLength({ rawHeaders: ['Content-Length', '201'] }, 200).status, 413);

    const h = 'a'.repeat(64);
    const h2 = 'b'.repeat(64);
    assert.strictEqual(validateUploadSha256({ rawHeaders: ['X-Checksum-Sha256', h] }, new URL('http://x/')).sha256, h);
    assert.strictEqual(validateUploadSha256({ rawHeaders: ['X-Checksum-Sha256', 'bad'] }, new URL('http://x/')).status, 400);
    assert.strictEqual(validateUploadSha256({ rawHeaders: ['X-Checksum-Sha256', h] }, new URL(`http://x/?sha256=${h2}`)).status, 400);
    assert.strictEqual(compareSha256TimingSafe(h, h.toUpperCase()), true);
    assert.strictEqual(compareSha256TimingSafe(h, h2), false);
  });

  await itAsync('Enforces 1/device, 4/global, quota exhaustion, and UTC day rollover safely', () => {
    let now = Date.UTC(2026, 11, 18, 23, 59, 0);
    const ctrl = createUploadAdmissionController({
      maxDailyBytesPerDevice: 1000,
      maxActivePerDevice: 1,
      maxActiveGlobal: 4,
      maxQuotaEntries: 16,
    }, () => now);

    const r1 = ctrl.tryReserve('dev1', 600);
    assert.strictEqual(r1.ok, true);
    assert.strictEqual(ctrl.tryReserve('dev1', 100).status, 429); // per-device limit

    const r2 = ctrl.tryReserve('dev2', 100);
    const r3 = ctrl.tryReserve('dev3', 100);
    const r4 = ctrl.tryReserve('dev4', 100);
    assert.strictEqual(r2.ok && r3.ok && r4.ok, true);
    assert.strictEqual(ctrl.tryReserve('dev5', 100).code, 'UPLOAD_LIMIT_GLOBAL'); // 5th global rejected

    // Roll clock past midnight UTC while dev1 reservation is still active, then release
    now += 120_000;
    ctrl.release(r1.reservation);
    ctrl.release(r2.reservation);
    ctrl.release(r3.reservation);
    ctrl.release(r4.reservation);

    // Exhaust dev1 quota cleanly on new day
    const d1 = ctrl.tryReserve('dev1', 600);
    ctrl.commit(d1.reservation);
    assert.strictEqual(ctrl.tryReserve('dev1', 401).code, 'UPLOAD_QUOTA_EXCEEDED');
    const d1Exact = ctrl.tryReserve('dev1', 400);
    assert.strictEqual(d1Exact.ok, true);
    ctrl.commit(d1Exact.reservation);
    assert.strictEqual(ctrl.getStats().activeGlobal, 0);
  });

  console.log('\n[Suite 2/3] Live Bridge /api/upload Bounds, Framing & Error Handling');

  const port = await getFreePort();
  const bridge = await startBridge(port, {
    SOKO_UPLOAD_MAX_BYTES: '1024',
    SOKO_UPLOAD_DAILY_QUOTA_BYTES: '1536',
    SOKO_UPLOAD_IDLE_TIMEOUT_MS: '350',
  });

  try {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`);
    const wsEvents = [];
    await new Promise((res, rej) => { ws.once('open', res); ws.once('error', rej); });
    ws.on('message', (d) => {
      try {
        const p = JSON.parse(d.toString('utf8'));
        if (String(p.packetType || '').startsWith('FILE_')) wsEvents.push(p);
      } catch {}
    });

    await itAsync('Accepts exact max size (1024B) via POST and 0-byte upload via PUT; rejects 1025B with 413', async () => {
      const exactBuf = crypto.randomBytes(1024);
      const exactHash = crypto.createHash('sha256').update(exactBuf).digest('hex');
      const ok = await uploadRequest(port, {
        filename: 'exact-1k.bin',
        body: exactBuf,
        headers: { 'X-Checksum-Sha256': exactHash },
      });
      assert.strictEqual(ok.status, 200);
      assert.strictEqual(ok.body.bytes, 1024);
      assert.strictEqual(ok.body.sha256, exactHash);

      const zero = await uploadRequest(port, { method: 'PUT', filename: 'empty.bin', body: Buffer.alloc(0) });
      assert.strictEqual(zero.status, 200);
      assert.strictEqual(zero.body.bytes, 0);

      const over = await uploadRequest(port, { filename: 'over-1k.bin', body: crypto.randomBytes(1025) });
      assert.strictEqual(over.status, 413);
      assert.strictEqual(fs.readdirSync(TEMP_TRANSFERS).some((f) => f.endsWith('.part') || f.startsWith('.soko-tmp-')), false);

      // Verify no hardcoded 1000000/42000000 telemetry values
      for (const ev of wsEvents) {
        assert.notStrictEqual(ev.payload.totalBytes, 1000000);
        assert.notStrictEqual(ev.payload.speedBytesPerSec, 42000000);
      }
    });

    await itAsync('Rejects absent, chunked, CL+TE, duplicate CL, invalid SHA-256, and checksum mismatch without leaking quota', async () => {
      const rNoCl = await rawHttp(port, `POST /api/upload?filename=nocl.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`);
      assert.strictEqual(rNoCl.status, 411);

      const rChunked = await rawHttp(port, `POST /api/upload?filename=chk.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n`);
      assert.strictEqual(rChunked.status, 411);

      const rSmuggle = await rawHttp(port, `POST /api/upload?filename=sm.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n`);
      assert.strictEqual(rSmuggle.status, 400);

      const rDup = await rawHttp(port, `POST /api/upload?filename=dup.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 4\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd`);
      assert.strictEqual(rDup.status, 400);

      const badHash = await uploadRequest(port, { filename: 'badhash.bin', body: Buffer.from('hi'), query: 'sha256=not-hex' });
      assert.strictEqual(badHash.status, 400);

      // Mismatch emits FILE_FAILED ONLY (not clobbered by FILE_CANCEL) and releases quota
      wsEvents.length = 0;
      const mismatch = await uploadRequest(port, {
        filename: 'mismatch.bin',
        body: Buffer.from('x'.repeat(512)),
        query: `sha256=${'0'.repeat(64)}`,
      });
      assert.strictEqual(mismatch.status, 400);
      assert.strictEqual(fs.readdirSync(TEMP_TRANSFERS).some((f) => f.endsWith('.part') || f.startsWith('.soko-tmp-')), false);
      await new Promise((r) => setTimeout(r, 50));
      assert.ok(wsEvents.some((e) => e.packetType === 'FILE_FAILED'), 'Expected FILE_FAILED on checksum mismatch');
      assert.strictEqual(wsEvents.some((e) => e.packetType === 'FILE_CANCEL'), false, 'FILE_CANCEL must not clobber FILE_FAILED');
    });

    await itAsync('Rejects Expect: 100-continue oversized uploads; sends 100 Continue for non-upload routes and valid uploads', async () => {
      const resp = await rawHttp(
        port,
        `POST /api/upload?filename=expect.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 2048\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n`
      );
      assert.strictEqual(resp.status, 413);
      assert.ok(!resp.raw.includes('100 Continue'), 'Must NOT send 100 Continue before rejecting oversized upload');

      // Non-upload route MUST still receive 100 Continue promptly
      const nonUpload = await new Promise((resolve) => {
        const sock = net.connect({ host: '127.0.0.1', port }, () => {
          sock.write(`POST /api/transfer HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n`);
        });
        let raw = '';
        let sentBody = false;
        sock.on('data', (c) => {
          raw += c.toString('utf8');
          if (!sentBody && raw.includes('100 Continue')) {
            sentBody = true;
            sock.write('{}');
          }
        });
        sock.on('close', () => resolve({ raw, sentBody }));
      });
      assert.strictEqual(nonUpload.sentBody, true, 'Non-upload route must receive 100 Continue');
      assert.ok(nonUpload.raw.includes('200 OK'), `Expected 200 OK on non-upload route, got: ${nonUpload.raw}`);
      await httpJson(port, 'POST', '/api/transfer/cancel');
    });

    await itAsync('Handles real half-closed under-run, mid-upload RST, idle timeout, and external cancel cleanly', async () => {
      // Real half-closed under-run: declare 100 bytes, send 20 bytes, then sock.end()
      const under = await new Promise((resolve) => {
        const sock = net.connect({ host: '127.0.0.1', port }, () => {
          sock.write(`POST /api/upload?filename=underrun.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 100\r\nConnection: close\r\n\r\n12345678901234567890`);
          sock.end();
        });
        let raw = '';
        sock.on('data', (c) => (raw += c.toString('utf8')));
        sock.on('close', () => {
          const m = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
          resolve(m ? Number(m[1]) : 0);
        });
      });
      assert.ok(under === 400 || under === 499 || under === 0, `Unexpected under-run status: ${under}`);
      await new Promise((r) => setTimeout(r, 100));
      assert.strictEqual(fs.existsSync(path.join(TEMP_TRANSFERS, 'underrun.bin')), false);
      assert.strictEqual(fs.readdirSync(TEMP_TRANSFERS).some((f) => f.endsWith('.part') || f.startsWith('.soko-tmp-')), false);

      // Slow/stalled upload hits 350ms idle timeout -> 408 and cleans .part
      const stalled = await new Promise((resolve) => {
        const sock = net.connect({ host: '127.0.0.1', port }, () => {
          sock.write(`POST /api/upload?filename=stalled.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 100\r\nConnection: close\r\n\r\nabc`);
        });
        let raw = '';
        sock.on('data', (c) => (raw += c.toString('utf8')));
        sock.on('close', () => {
          const m = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
          resolve(m ? Number(m[1]) : 0);
        });
      });
      assert.strictEqual(stalled, 408);
      assert.strictEqual(fs.readdirSync(TEMP_TRANSFERS).some((f) => f.endsWith('.part') || f.startsWith('.soko-tmp-')), false);

      // External /api/transfer/cancel during active upload cleans .part and frees slot/quota
      const cancelPromise = new Promise((resolve) => {
        const sock = net.connect({ host: '127.0.0.1', port }, () => {
          sock.write(`POST /api/upload?filename=ext-cancel.bin HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 200\r\nConnection: close\r\n\r\nhello`);
        });
        let raw = '';
        sock.on('data', (c) => (raw += c.toString('utf8')));
        sock.on('close', () => {
          const m = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
          resolve(m ? Number(m[1]) : 0);
        });
      });
      await new Promise((r) => setTimeout(r, 40));
      const cancelRes = await httpJson(port, 'POST', '/api/transfer/cancel');
      assert.strictEqual(cancelRes.status, 200);
      assert.strictEqual(await cancelPromise, 499);
      assert.strictEqual(fs.readdirSync(TEMP_TRANSFERS).some((f) => f.endsWith('.part') || f.startsWith('.soko-tmp-')), false);
    });

    await itAsync('Rejects overlapping upload and /api/transfer with 409 without cancelling active upload; enforces daily quota', async () => {
      // Remaining quota is 1536 - 1024 = 512 bytes
      const bodyA = Buffer.from('A'.repeat(512));
      const hashA = crypto.createHash('sha256').update(bodyA).digest('hex');

      const uploadAPromise = new Promise((resolve, reject) => {
        const sock = net.connect({ host: '127.0.0.1', port }, () => {
          sock.write(`POST /api/upload?filename=upload-a.bin&sha256=${hashA} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 512\r\nConnection: close\r\n\r\n`);
          sock.write(bodyA.subarray(0, 128));
          setTimeout(() => {
            if (!sock.destroyed) sock.write(bodyA.subarray(128));
          }, 150);
        });
        let raw = '';
        sock.on('data', (c) => (raw += c.toString('utf8')));
        sock.on('close', () => {
          const m = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
          resolve({ status: m ? Number(m[1]) : 0, raw });
        });
        sock.on('error', reject);
      });

      await new Promise((r) => setTimeout(r, 40));
      // Overlapping upload must be rejected (429 per-device limit or 409 busy) without killing upload A
      const overlap = await uploadRequest(port, { filename: 'upload-b.bin', body: Buffer.from('B'.repeat(16)) });
      assert.ok(overlap.status === 429 || overlap.status === 409, `Expected 429/409 for overlap, got ${overlap.status}`);

      // Simulated transfer must also fail with 409 while real upload is active
      const sim = await httpJson(port, 'POST', '/api/transfer', { filename: 'sim.apk' });
      assert.strictEqual(sim.status, 409);

      const resA = await uploadAPromise;
      assert.strictEqual(resA.status, 200, `Upload A must still complete 200: ${resA.raw}`);
      const savedA = fs.readFileSync(path.join(TEMP_TRANSFERS, 'upload-a.bin'));
      assert.strictEqual(crypto.createHash('sha256').update(savedA).digest('hex'), hashA);

      // Daily quota (1536 = 1024 + 512) is now exhausted -> next 1-byte upload returns 429
      const exhausted = await uploadRequest(port, { filename: 'over-quota.bin', body: Buffer.from('Z') });
      assert.strictEqual(exhausted.status, 429);
      assert.strictEqual(exhausted.body.code, 'UPLOAD_QUOTA_EXCEEDED');
    });

    ws.close();

    console.log('\n[Suite 3/3] Write-Error Safety (Read-Only Transfer Directory)');
    await itAsync('Handles writeStream errors cleanly without crashing bridge', async () => {
      const roDir = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-upload-ro-'));
      fs.chmodSync(roDir, 0o555);
      const roPort = await getFreePort();
      const roBridge = await startBridge(roPort, { SOKO_TRANSFERS_DIR: roDir, SOKO_UPLOAD_MAX_BYTES: '1024' });
      try {
        // Note: if running as root, chmod 0555 won't fail writes; verify bridge stays alive either way
        const res = await uploadRequest(roPort, { filename: 'ro-test.bin', body: Buffer.from('hello') });
        if (process.getuid && process.getuid() !== 0) {
          assert.ok(res.status === 500 || res.status === 507, `Expected 500/507 on read-only dir, got ${res.status}`);
        }
        const alive = await httpJson(roPort, 'GET', '/api/status');
        assert.strictEqual(alive.status, 200);
      } finally {
        await stopBridge(roBridge);
        fs.chmodSync(roDir, 0o755);
        fs.rmSync(roDir, { recursive: true, force: true });
      }
    });

    console.log('\n================================================================');
    console.log(` RESULTS: ${passed} / ${total} Step 09 upload resource tests passed (100%)`);
    console.log('================================================================');
  } finally {
    await stopBridge(bridge);
    fs.rmSync(TEMP_CONFIG, { recursive: true, force: true });
    fs.rmSync(TEMP_TRANSFERS, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
