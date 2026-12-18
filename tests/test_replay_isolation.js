#!/usr/bin/env node
/**
 * Step 08 — Isolated replay protection & reconnect state integration test suite.
 * Exercises real WebSocket/HTTP traffic against an isolated bridge instance on a
 * disposable loopback port and temporary SOKO_CONFIG_DIR.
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
const { EnvelopeCipher } = require('../packages/security');

const TEMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-replay-sec-'));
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

function startBridge(port) {
  const proc = spawn(process.execPath, [BRIDGE_SCRIPT], {
    env: {
      ...process.env,
      PORT: String(port),
      SOKO_CONFIG_DIR: TEMP_DIR,
      SOKO_DISABLE_MUSIC_CONNECTOR: '1',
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

function connectClient(port, simRemoteIp = null) {
  return new Promise((resolve, reject) => {
    const headers = simRemoteIp ? { 'x-simulate-remote-ip': simRemoteIp } : {};
    const ws = new WebSocket(`ws://127.0.0.1:${port}`, { headers });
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
        const waiter = {
          type,
          resolve: (p) => {
            clearTimeout(timer);
            resW(p);
          },
        };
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

    ws.once('open', () => resolve({ ws, waitFor, send, close, clearQueue: () => { queue.length = 0; } }));
    ws.once('error', reject);
  });
}

async function pairDevice(port, desktop, devId, devName, simIp) {
  const pinRes = await httpJson(port, 'GET', '/api/devices/pending-pin');
  assert.strictEqual(pinRes.status, 200);
  const pin = pinRes.body.pin;

  const client = await connectClient(port, simIp);
  await client.waitFor('BRIDGE_STATUS');

  client.send({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'PAIR_REQUEST',
    payload: { deviceId: devId, deviceName: devName, model: 'TestPhone', pin },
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
  assert.ok(confirm.payload && confirm.payload.token && confirm.payload.sessionKey);
  return {
    client,
    deviceId: devId,
    token: confirm.payload.token,
    refreshToken: confirm.payload.refreshToken,
    sessionKey: confirm.payload.sessionKey,
    cipher: new EnvelopeCipher(confirm.payload.sessionKey, { deviceId: devId }),
  };
}

async function run() {
  console.log('================================================================');
  console.log(' SOKO STEP 08 REPLAY ISOLATION & RECONNECT TEST SUITE');
  console.log('================================================================');

  const port = await getFreePort();
  const bridge = await startBridge(port);

  try {
    const desktop = await connectClient(port);
    await desktop.waitFor('BRIDGE_STATUS');

    const alice = await pairDevice(port, desktop, 'alice-dev-1', 'Alice Phone', '192.168.50.10');
    const bob = await pairDevice(port, desktop, 'bob-dev-2', 'Bob Phone', '192.168.50.20');

    await itAsync('Two simultaneous devices keep independent replay counters (both use packet_id 1 & 2)', async () => {
      const a1 = alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 1 });
      const b1 = bob.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 1 });
      alice.client.send(a1);
      assert.strictEqual((await alice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');
      bob.client.send(b1);
      assert.strictEqual((await bob.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');

      // Alice replays 1 -> rejected; Bob uses 2 -> succeeds
      alice.client.send(a1);
      const alert = await alice.client.waitFor('SECURITY_ALERT');
      assert.strictEqual(alert.payload.error, 'DECRYPTION_FAILED');

      const b2 = bob.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 2 });
      bob.client.send(b2);
      assert.strictEqual((await bob.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');
    });

    await itAsync('Rejects cross-device ENCRYPTED_PACKET fallback on unauth socket and Bob socket', async () => {
      const capturedAlice = alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 2 });

      const attacker = await connectClient(port, '192.168.50.99');
      await attacker.waitFor('BRIDGE_STATUS');
      attacker.send({ ...capturedAlice, deviceId: alice.deviceId });
      const atkAlert = await attacker.waitFor('SECURITY_ALERT');
      assert.strictEqual(atkAlert.payload.error, 'DECRYPTION_FAILED');
      await attacker.close();

      // Bob tries sending Alice's envelope claiming Alice's deviceId
      bob.client.send({ ...capturedAlice, deviceId: alice.deviceId });
      const bobAlert = await bob.client.waitFor('SECURITY_ALERT');
      assert.strictEqual(bobAlert.payload.error, 'DECRYPTION_FAILED');

      // Alice's legitimate packetId 2 must STILL succeed (never decrypted/recorded by attacker/Bob)
      alice.client.send(capturedAlice);
      assert.strictEqual((await alice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');
    });

    await itAsync('Anonymous MAX_SAFE_INTEGER / NaN / negative / float packetIds cannot DoS paired devices', async () => {
      const anon = await connectClient(port, '192.168.50.77');
      await anon.waitFor('BRIDGE_STATUS');
      for (const badId of [Number.MAX_SAFE_INTEGER, -5, 1.25]) {
        anon.send({ magic: 'SK', version: 1, packetId: badId, timestamp: Date.now(), packetType: 'FETCH_TOKEN_STATS', payload: {} });
      }
      // Also send literal NaN (JSON turns NaN into null, invalid)
      anon.send({ magic: 'SK', version: 1, packetId: null, timestamp: Date.now(), packetType: 'FETCH_TOKEN_STATS', payload: {} });
      await anon.close();

      alice.client.send(alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 3 }));
      assert.strictEqual((await alice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');
      bob.client.send(bob.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 3 }));
      assert.strictEqual((await bob.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');
    });

    await itAsync('Supports out-of-order within sliding window and rejects duplicate and clock-drifted packets', async () => {
      alice.client.send(alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 10 }));
      assert.strictEqual((await alice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');

      const pkt8 = alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 8 });
      alice.client.send(pkt8);
      assert.strictEqual((await alice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');

      // Duplicate 8 fails
      alice.client.send(pkt8);
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.error, 'DECRYPTION_FAILED');

      // Clock rollback >60s fails with TIMESTAMP_EXPIRED
      alice.client.send({
        magic: 'SK',
        version: 1,
        packetId: 11,
        timestamp: Date.now() - 65000,
        packetType: 'FETCH_TOKEN_STATS',
        payload: {},
      });
      const driftAlert = await alice.client.waitFor('SECURITY_ALERT');
      assert.ok(driftAlert.payload.error.includes('Timestamp drift'));
    });

    await itAsync('Reconnect with same token/sessionKey preserves replay guard (replayed packet_id rejected)', async () => {
      const env12 = alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 12 });
      alice.client.send(env12);
      assert.strictEqual((await alice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');
      await alice.client.close();

      // Reconnect on brand new socket using saved bearer token
      const reconn = await connectClient(port, '192.168.50.10');
      await reconn.waitFor('BRIDGE_STATUS');
      reconn.send({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'PAIR_REQUEST',
        payload: { deviceId: alice.deviceId, deviceName: 'Alice Phone', token: alice.token },
      });
      await reconn.waitFor('PAIR_CONFIRM');

      // Replay packet_id 12 on the new socket -> MUST FAIL!
      reconn.send(env12);
      assert.strictEqual((await reconn.waitFor('SECURITY_ALERT')).payload.error, 'DECRYPTION_FAILED');

      // Next monotonic packet_id 13 -> succeeds!
      reconn.send(alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 13 }));
      assert.strictEqual((await reconn.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');
      alice.client = reconn;
    });

    await itAsync('Plaintext token-bearing packet replay on fresh socket is rejected before auto-auth', async () => {
      const plainId = Date.now() * 100 + 7;
      const plainPkt = {
        magic: 'SK',
        version: 1,
        packetId: plainId,
        timestamp: Date.now(),
        packetType: 'FETCH_TOKEN_STATS',
        token: bob.token,
        deviceId: bob.deviceId,
        payload: { token: bob.token, deviceId: bob.deviceId },
      };
      bob.client.send(plainPkt);
      await bob.client.waitFor('TOKEN_STATS_UPDATE');

      const fresh = await connectClient(port, '192.168.50.25');
      await fresh.waitFor('BRIDGE_STATUS');
      fresh.send(plainPkt);
      const alert = await fresh.waitFor('SECURITY_ALERT');
      assert.strictEqual(alert.payload.error, 'DUPLICATE_PACKET_ID');
      await fresh.close();
    });

    await itAsync('Token refresh keeps encrypted replay window alive (sessionKey unchanged)', async () => {
      const env14 = alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 14 });
      alice.client.send(env14);
      assert.strictEqual((await alice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');

      alice.client.send({
        magic: 'SK',
        version: 1,
        packetId: Date.now() * 100 + 19,
        timestamp: Date.now(),
        packetType: 'TOKEN_REFRESH',
        payload: { refreshToken: alice.refreshToken, deviceId: alice.deviceId },
      });
      const refreshed = await alice.client.waitFor('TOKEN_REFRESH_CONFIRM');
      assert.strictEqual(refreshed.payload.success, true);
      alice.token = refreshed.payload.token;
      alice.refreshToken = refreshed.payload.refreshToken;

      // Replaying pre-refresh encrypted packet_id 14 MUST still fail
      alice.client.send(env14);
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.error, 'DECRYPTION_FAILED');

      // Continuing with packet_id 15 succeeds
      alice.client.send(alice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 15 }));
      assert.strictEqual((await alice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');
    });

    await itAsync('Re-pair bumps epoch with fresh sessionKey (restarting at packet_id 1 works); unpair isolates Alice from Bob', async () => {
      const oldAliceCipher = alice.cipher;
      await alice.client.close();
      const repairedAlice = await pairDevice(port, desktop, alice.deviceId, 'Alice Phone', '192.168.50.10');

      // Old sessionKey ciphertext fails
      repairedAlice.client.send(oldAliceCipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 99 }));
      assert.strictEqual((await repairedAlice.client.waitFor('SECURITY_ALERT')).payload.error, 'DECRYPTION_FAILED');

      // Fresh epoch allows packet_id 1
      repairedAlice.client.send(repairedAlice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 1 }));
      assert.strictEqual((await repairedAlice.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');

      // Unpair Alice via HTTP -> Alice receives DEVICE_UNPAIRED and socket closes with 4001; Bob stays working
      const aliceClosePromise = new Promise((resolve) => repairedAlice.client.ws.once('close', (code) => resolve(code)));
      const unpairRes = await httpJson(port, 'POST', '/api/unpair', { deviceId: alice.deviceId });
      assert.strictEqual(unpairRes.status, 200);
      await repairedAlice.client.waitFor('DEVICE_UNPAIRED');
      assert.strictEqual(await aliceClosePromise, 4001, 'Unpaired device socket must close immediately with 4001');

      // Reconnecting with the unpaired token must NOT authorize
      const aliceRe = await connectClient(port, '192.168.50.10');
      aliceRe.send({
        magic: 'SK',
        version: 1,
        packetId: 1,
        timestamp: Date.now(),
        packetType: 'COMPANION_ANNOUNCE',
        payload: { deviceId: alice.deviceId, token: repairedAlice.token },
      });
      await aliceRe.waitFor('BRIDGE_STATUS');
      aliceRe.send(repairedAlice.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 2 }));
      assert.strictEqual((await aliceRe.waitFor('SECURITY_ALERT')).payload.error, 'DECRYPTION_FAILED');
      await aliceRe.close();

      bob.client.send(bob.cipher.encrypt({ type: 'HEARTBEAT_PING' }, { packetId: 4 }));
      assert.strictEqual((await bob.client.waitFor('HEARTBEAT_PONG')).packetType, 'HEARTBEAT_PONG');

      // Revoke all requires owner confirmation and closes Bob's socket immediately with 4001
      const bobClosePromise = new Promise((resolve) => bob.client.ws.once('close', (code) => resolve(code)));
      const confRes = await httpJson(port, 'POST', '/api/security/confirmations', { action: 'auth.revoke_all' });
      assert.strictEqual(confRes.status, 201);
      const revokeRes = await httpJson(port, 'POST', '/api/auth/revoke-all', { confirmationId: confRes.body.confirmationId });
      assert.strictEqual(revokeRes.status, 200);
      await bob.client.waitFor('DEVICE_UNPAIRED');
      assert.strictEqual(await bobClosePromise, 4001, 'Revoked device socket must close immediately with 4001');

      await repairedAlice.client.close();
      await bob.client.close();
    });

    await itAsync('Rejects spoofed _replayChecked: true and omitted packetId/timestamp on non-exempt plaintext packets', async () => {
      const carol = await pairDevice(port, desktop, 'carol-dev-3', 'Carol Phone', '192.168.50.30');
      const pid = Date.now() * 100 + 31;
      const pkt = {
        magic: 'SK',
        version: 1,
        packetId: pid,
        timestamp: Date.now(),
        packetType: 'FETCH_TOKEN_STATS',
        token: carol.token,
        deviceId: carol.deviceId,
        payload: { token: carol.token, deviceId: carol.deviceId },
      };
      carol.client.send(pkt);
      await carol.client.waitFor('TOKEN_STATS_UPDATE');

      // Spoof _replayChecked: true must NOT bypass replay protection
      carol.client.send({ ...pkt, _replayChecked: true });
      assert.strictEqual((await carol.client.waitFor('SECURITY_ALERT')).payload.error, 'DUPLICATE_PACKET_ID');

      // Missing packetId must fail closed
      const noId = { ...pkt };
      delete noId.packetId;
      carol.client.send(noId);
      assert.strictEqual((await carol.client.waitFor('SECURITY_ALERT')).payload.error, 'INVALID_PACKET_ID');

      // Missing timestamp must fail closed
      const noTs = { ...pkt, packetId: pid + 1 };
      delete noTs.timestamp;
      carol.client.send(noTs);
      assert.strictEqual((await carol.client.waitFor('SECURITY_ALERT')).payload.error, 'INVALID_TIMESTAMP');

      await carol.client.close();
    });

    await itAsync('Unauthenticated COMPANION_ANNOUNCE deviceId spoofing cannot steal PAIR_CONFIRM credentials', async () => {
      const victimId = 'victim-dev-4';
      const attacker = await connectClient(port, '192.168.50.88');
      await attacker.waitFor('BRIDGE_STATUS');
      attacker.send({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'COMPANION_ANNOUNCE',
        payload: { deviceId: victimId, deviceName: 'Fake Victim' },
      });
      await attacker.waitFor('ANNOUNCE_ACK');

      const attackerGotConfirm = new Promise((resolve) => {
        const onMsg = (d) => {
          try {
            const p = JSON.parse(d.toString('utf8'));
            if (p.packetType === 'PAIR_CONFIRM') resolve(true);
          } catch {}
        };
        attacker.ws.on('message', onMsg);
        setTimeout(() => { attacker.ws.off('message', onMsg); resolve(false); }, 350);
      });

      const victim = await pairDevice(port, desktop, victimId, 'Real Victim', '192.168.50.40');
      assert.strictEqual(await attackerGotConfirm, false, 'Attacker socket must NEVER receive victim PAIR_CONFIRM');

      // Clean up
      await httpJson(port, 'POST', '/api/unpair', { deviceId: victimId });
      await victim.client.close();
      await attacker.close();
    });

    await itAsync('sokoCrypto.js preserves replay state on same-key reconnect, resets on new key, and avoids pre-GCM poisoning', async () => {
      const vm = require('vm');
      const code = fs.readFileSync(path.resolve(__dirname, '../apps/mobile/companion/crypto/sokoCrypto.js'), 'utf8');
      const ctx = {
        window: null,
        crypto: globalThis.crypto,
        TextEncoder,
        TextDecoder,
        btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
        atob: (s) => Buffer.from(s, 'base64').toString('binary'),
        Uint8Array,
        ArrayBuffer,
        Date,
        Set,
        JSON,
        Number,
        Math,
        console,
      };
      ctx.window = ctx;
      vm.runInNewContext(code, ctx);
      const sc = ctx.SokoCrypto;

      const key1 = '11'.repeat(32);
      const key2 = '22'.repeat(32);
      assert.strictEqual(await sc.setSessionKey(key1), true);
      const e1 = await sc.encryptPayload({ msg: 'hello' }, 'HEARTBEAT_PING');
      assert.strictEqual(e1.packet_id, 1);

      // Re-importing same key must NOT reset sequence back to 0
      assert.strictEqual(await sc.setSessionKey(key1), true);
      const e2 = await sc.encryptPayload({ msg: 'world' }, 'HEARTBEAT_PING');
      assert.strictEqual(e2.packet_id, 2);

      // Tampered e2 must NOT poison seenPacketIds
      const tampered = { ...e2, ciphertext: Buffer.from('bad').toString('base64') };
      let threw = false;
      try { await sc.decryptEnvelope(tampered); } catch { threw = true; }
      assert.strictEqual(threw, true);
      const dec2 = await sc.decryptEnvelope(e2);
      assert.strictEqual(dec2.payload.msg, 'world');

      // Same-key reload must still reject replayed e2
      assert.strictEqual(await sc.setSessionKey(key1), true);
      let dupThrew = false;
      try { await sc.decryptEnvelope(e2); } catch { dupThrew = true; }
      assert.strictEqual(dupThrew, true);

      // New key resets sequence to 1
      assert.strictEqual(await sc.setSessionKey(key2), true);
      const eNew = await sc.encryptPayload({ msg: 'fresh' }, 'HEARTBEAT_PING');
      assert.strictEqual(eNew.packet_id, 1);
    });

    await desktop.close();
    console.log('\n================================================================');
    console.log(` RESULTS: ${passed} / ${total} Step 08 replay isolation tests passed (100%)`);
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
