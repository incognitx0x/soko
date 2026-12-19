/**
 * Step 11 (S-04) — Remote Feature Scopes, Persistent Toggles, Zero-Shell CLI & Confirmations
 *
 * Comprehensive unit + live-bridge adversarial test suite verifying:
 * - Default-deny capability scopes and alias synchronization
 * - Default-off persistent remote_features.json (0600, fail-closed on corruption)
 * - Shell-free CLI whitelist (rejecting 'test', 'agy-test', prototype keys, arbitrary args)
 * - Non-spoofable WS encryption check on AGENT_SEND_PROMPT
 * - Approved workspace realpathSync containment & symlinked transcript rejection
 * - No --dangerously-skip-permissions flag passed to stub `agy`
 * - One-use, expiring, principal+action+target-bound destructive confirmations
 * - Owner-only HTTP & WS trust mutations and immediate 4001/4003 socket termination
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
  DEFAULT_DEVICE_SCOPES,
  validateRequestedScopes,
  loadRemoteFeatures,
  saveRemoteFeatures,
  isDestructivePrompt,
  isPathWithinApprovedWorkspaces,
  sha256Hex,
  createConfirmationManager,
} = require('../scripts/capability_policy');
const { TrustStore, EnvelopeCipher } = require('../packages/security');
const { AgentSessionManager } = require('../packages/agent-remote');

const REPO_ROOT = path.resolve(__dirname, '..');
const BRIDGE_SCRIPT = path.join(REPO_ROOT, 'scripts', 'soko_bridge.js');

let passed = 0;
let failed = 0;

function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  ✓ [PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  ✗ [FAIL] ${name}: ${err.message}`);
  }
}

async function checkAsync(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  ✓ [PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  ✗ [FAIL] ${name}: ${err.message}`);
  }
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      s.close(() => resolve(addr.port));
    });
    s.on('error', reject);
  });
}

function httpJson(port, method, urlPath, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? JSON.stringify(body) : null;
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: urlPath,
        method,
        headers: {
          Host: `127.0.0.1:${port}`,
          ...(payload !== null
            ? {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload),
              }
            : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = JSON.parse(raw); } catch {}
          resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function connectClient(port, simIp = null) {
  return new Promise((resolve, reject) => {
    const headers = { Host: `127.0.0.1:${port}` };
    if (simIp) headers['x-simulate-remote-ip'] = simIp;
    const ws = new WebSocket(`ws://127.0.0.1:${port}`, { headers });
    const queue = [];
    const waiters = [];
    let closeEvent = null;

    ws.on('message', (data) => {
      let pkt;
      try { pkt = JSON.parse(data.toString('utf8')); } catch { return; }
      const idx = waiters.findIndex((w) => w.match(pkt));
      if (idx !== -1) {
        const [w] = waiters.splice(idx, 1);
        w.resolve(pkt);
      } else {
        queue.push(pkt);
      }
    });

    const closeWaiters = [];
    ws.on('close', (code, reason) => {
      closeEvent = { code, reason: reason ? reason.toString('utf8') : '' };
      while (closeWaiters.length) closeWaiters.shift()(closeEvent);
    });

    const waitFor = (matchOrType, timeoutMs = 4000) => {
      const match = typeof matchOrType === 'function'
        ? matchOrType
        : (p) => p.packetType === matchOrType;
      const idx = queue.findIndex(match);
      if (idx !== -1) return Promise.resolve(queue.splice(idx, 1)[0]);
      return new Promise((resW, rejW) => {
        const waiter = {
          match,
          resolve: (p) => {
            clearTimeout(timer);
            resW(p);
          },
        };
        const timer = setTimeout(() => {
          const wIdx = waiters.indexOf(waiter);
          if (wIdx !== -1) waiters.splice(wIdx, 1);
          rejW(new Error(`Timeout waiting for WS packet ${typeof matchOrType === 'string' ? matchOrType : '(predicate)'}`));
        }, timeoutMs);
        waiters.push(waiter);
      });
    };

    const waitForClose = (timeoutMs = 4000) => {
      if (closeEvent) return Promise.resolve(closeEvent);
      return new Promise((resC, rejC) => {
        const timer = setTimeout(() => rejC(new Error('Timeout waiting for WS close')), timeoutMs);
        closeWaiters.push((ev) => {
          clearTimeout(timer);
          resC(ev);
        });
      });
    };

    const send = (pkt) => ws.send(JSON.stringify(pkt));
    const close = () => new Promise((r) => {
      if (ws.readyState === WebSocket.CLOSED) return r();
      ws.once('close', r);
      ws.terminate();
    });

    ws.once('open', () => resolve({
      ws,
      waitFor,
      waitForClose,
      send,
      close,
      clearQueue: () => { queue.length = 0; },
    }));
    ws.once('error', reject);
  });
}

async function pairDevice(port, desktop, devId, devName, simIp) {
  const pinRes = await httpJson(port, 'GET', '/api/devices/pending-pin');
  assert.strictEqual(pinRes.status, 200, 'Loopback pending-pin must succeed');
  const pin = pinRes.body.pin;

  const client = await connectClient(port, simIp);
  await client.waitFor('BRIDGE_STATUS');

  client.send({
    magic: 'SK',
    version: 1,
    packetId: 1,
    timestamp: Date.now(),
    packetType: 'PAIR_REQUEST',
    payload: {
      deviceId: devId,
      deviceName: devName,
      model: 'Test Device',
      pin,
    },
  });

  await desktop.waitFor((p) => p.packetType === 'PAIR_REQUEST_PENDING' && p.payload?.deviceId === devId);
  desktop.send({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'PAIR_DECISION',
    payload: { deviceId: devId, approved: true },
  });

  const confirm = await client.waitFor('PAIR_CONFIRM');
  assert.strictEqual(confirm.payload.status, 'authorized');
  const token = confirm.payload.token;
  const sessionKey = confirm.payload.sessionKey;
  const cipher = new EnvelopeCipher(sessionKey);
  client.clearQueue();
  return { client, deviceId: devId, token, sessionKey, cipher };
}

async function waitForBridge(port, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await httpJson(port, 'GET', '/api/status');
      if (res.status === 200) return res;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Bridge did not become ready on port ${port}`);
}

async function run() {
  console.log('\n================================================================');
  console.log(' SOKO STEP 11 — FEATURE SCOPES, TOGGLES & CONFIRMATIONS TESTS');
  console.log('================================================================\n');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-step11-'));
  const configDir = path.join(tmpRoot, 'config');
  const transfersDir = path.join(tmpRoot, 'transfers');
  const brainDir = path.join(tmpRoot, 'brain');
  const approvedWs = path.join(tmpRoot, 'approved-ws');
  const unapprovedWs = path.join(tmpRoot, 'unapproved-ws');
  const siblingPrefixWs = path.join(tmpRoot, 'approved-ws-evil');
  const stubBinDir = path.join(tmpRoot, 'bin');
  const agyLogFile = path.join(tmpRoot, 'agy-invocations.jsonl');

  for (const d of [configDir, transfersDir, brainDir, approvedWs, unapprovedWs, siblingPrefixWs, stubBinDir]) {
    fs.mkdirSync(d, { recursive: true });
  }

  // Create executable stub `agy` recording exact argv + cwd (proves --dangerously-skip-permissions is never passed and cwd is approved)
  const stubAgyPath = path.join(stubBinDir, 'agy');
  fs.writeFileSync(
    stubAgyPath,
    `#!/usr/bin/env node
const fs = require('fs');
const rec = { args: process.argv.slice(2), cwd: process.cwd() };
fs.appendFileSync(${JSON.stringify(agyLogFile)}, JSON.stringify(rec) + '\\n');
process.stdout.write('STUB_AGY_OK');
`,
    { mode: 0o755 }
  );

  let bridgeProc = null;
  let desktop = null;

  try {
    // ── 1. Unit tests for capability_policy.js ────────────────────────────────
    check('validateRequestedScopes blocks device.manage, *, unknown, and deduplicates all 12 enforced scopes', () => {
      assert.strictEqual(validateRequestedScopes(['device.manage']).ok, false);
      assert.strictEqual(validateRequestedScopes(['*']).ok, false);
      assert.strictEqual(validateRequestedScopes(['shell.exec']).ok, false);
      assert.strictEqual(validateRequestedScopes('cli.read').ok, false);
      assert.strictEqual(validateRequestedScopes([123]).ok, false);
      const ok = validateRequestedScopes(['cli.read', 'agent.read', 'files.write', 'notify.write', 'auth.refresh', 'cli.read']);
      assert.strictEqual(ok.ok, true);
      assert.deepStrictEqual(ok.scopes, ['cli.read', 'agent.read', 'files.write', 'notify.write', 'auth.refresh']);
    });

    check('loadRemoteFeatures defaults OFF, persists 0600, and fails closed on corrupt JSON', () => {
      const unitCfg = path.join(tmpRoot, 'unit-cfg');
      const d = loadRemoteFeatures(unitCfg);
      assert.strictEqual(d.remoteCliEnabled, false);
      assert.strictEqual(d.remoteAgentDispatchEnabled, false);
      assert.deepStrictEqual(d.approvedWorkspaces, []);

      saveRemoteFeatures(unitCfg, {
        remoteCliEnabled: true,
        remoteAgentDispatchEnabled: true,
        approvedWorkspaces: [approvedWs],
      });
      const filePath = path.join(unitCfg, 'remote_features.json');
      if (os.platform() !== 'win32') {
        assert.strictEqual(fs.statSync(filePath).mode & 0o777, 0o600, 'remote_features.json must be mode 0600');
      }
      const loaded = loadRemoteFeatures(unitCfg);
      assert.strictEqual(loaded.remoteCliEnabled, true);
      assert.strictEqual(loaded.remoteAgentDispatchEnabled, true);

      fs.writeFileSync(filePath, '{not valid json!!!');
      const corrupt = loadRemoteFeatures(unitCfg);
      assert.strictEqual(corrupt.remoteCliEnabled, false);
      assert.strictEqual(corrupt.remoteAgentDispatchEnabled, false);
      assert.deepStrictEqual(corrupt.approvedWorkspaces, []);
    });

    check('isDestructivePrompt catches dangerous instructions and allows benign prompts', () => {
      assert.strictEqual(isDestructivePrompt('please run rm -rf /tmp/foo'), true);
      assert.strictEqual(isDestructivePrompt('rm -r -f ./build'), true);
      assert.strictEqual(isDestructivePrompt('rm -r ./build'), true);
      assert.strictEqual(isDestructivePrompt('git push origin main --force'), true);
      assert.strictEqual(isDestructivePrompt('git push origin +main'), true);
      assert.strictEqual(isDestructivePrompt('git push\n--force'), true);
      assert.strictEqual(isDestructivePrompt('git reset --hard HEAD~1'), true);
      assert.strictEqual(isDestructivePrompt('git clean -d -f'), true);
      assert.strictEqual(isDestructivePrompt('git branch -D main'), true);
      assert.strictEqual(isDestructivePrompt('DROP TABLE users;'), true);
      assert.strictEqual(isDestructivePrompt('DELETE FROM sessions;'), true);
      assert.strictEqual(isDestructivePrompt('find . -name "*.log" -delete'), true);
      assert.strictEqual(isDestructivePrompt('chmod -R 0777 .'), true);
      assert.strictEqual(isDestructivePrompt('shred secret.txt'), true);
      assert.strictEqual(isDestructivePrompt('sudo systemctl restart foo'), true);
      assert.strictEqual(isDestructivePrompt('git commit --no-verify'), true);
      assert.strictEqual(isDestructivePrompt('run agy --dangerously-skip-permissions'), true);
      assert.strictEqual(isDestructivePrompt('Summarize the README file please'), false);
    });

    check('isPathWithinApprovedWorkspaces fails closed, blocks prefix confusion & symlink escape', () => {
      assert.strictEqual(isPathWithinApprovedWorkspaces(approvedWs, []), false);
      assert.strictEqual(isPathWithinApprovedWorkspaces(approvedWs, [approvedWs]), true);
      assert.strictEqual(isPathWithinApprovedWorkspaces(siblingPrefixWs, [approvedWs]), false);

      const linkInside = path.join(approvedWs, 'escape-link');
      try { fs.unlinkSync(linkInside); } catch {}
      fs.symlinkSync(unapprovedWs, linkInside);
      assert.strictEqual(isPathWithinApprovedWorkspaces(linkInside, [approvedWs]), false);
      fs.unlinkSync(linkInside);
    });

    await checkAsync('ConfirmationManager enforces format, expiry, action, principal, target, and single-use concurrency', async () => {
      let now = 1_000_000;
      const mgr = createConfirmationManager({ ttlMs: 10_000, nowFn: () => now });

      assert.strictEqual(mgr.consume({ action: 'auth.revoke_all', principalKey: 'owner', target: '*' }).code, 'CONFIRMATION_REQUIRED');
      assert.strictEqual(mgr.consume({ confirmationId: 'bad', action: 'auth.revoke_all', principalKey: 'owner', target: '*' }).code, 'CONFIRMATION_INVALID');

      const c1 = mgr.issue({ action: 'agent.destructive_prompt', principalKey: 'device:alice', target: 'hash1' });
      assert.strictEqual(mgr.consume({ confirmationId: c1.confirmationId, action: 'auth.revoke_all', principalKey: 'device:alice', target: 'hash1' }).code, 'CONFIRMATION_ACTION_MISMATCH');
      assert.strictEqual(mgr.consume({ confirmationId: c1.confirmationId, action: 'agent.destructive_prompt', principalKey: 'device:bob', target: 'hash1' }).code, 'CONFIRMATION_DEVICE_MISMATCH');
      assert.strictEqual(mgr.consume({ confirmationId: c1.confirmationId, action: 'agent.destructive_prompt', principalKey: 'device:alice', target: 'hash2' }).code, 'CONFIRMATION_TARGET_MISMATCH');

      // Concurrent double-submit: exactly one must succeed
      const [r1, r2] = await Promise.all([
        Promise.resolve().then(() => mgr.consume({ confirmationId: c1.confirmationId, action: 'agent.destructive_prompt', principalKey: 'device:alice', target: 'hash1' })),
        Promise.resolve().then(() => mgr.consume({ confirmationId: c1.confirmationId, action: 'agent.destructive_prompt', principalKey: 'device:alice', target: 'hash1' })),
      ]);
      assert.strictEqual([r1.ok, r2.ok].filter(Boolean).length, 1, 'Exactly one concurrent consume may succeed');

      const c2 = mgr.issue({ action: 'auth.revoke_all', principalKey: 'owner', target: '*', ttlMs: 2000 });
      now += 3000;
      const expRes = mgr.consume({ confirmationId: c2.confirmationId, action: 'auth.revoke_all', principalKey: 'owner', target: '*' });
      assert.strictEqual(expRes.ok, false);
    });

    // ── 2. TrustStore alias scope sync & AgentSessionManager unit tests ────────
    check('TrustStore defaults to minimal scopes and syncs setScopes across sessionKey aliases', () => {
      const tsDir = path.join(tmpRoot, 'ts-cfg');
      const store = new TrustStore({ configDir: tsDir });
      store.set('dev-a', { token: 't1', sessionKey: 'sk-shared', expiresAt: Date.now() + 60000 });
      store.set('dev-a-alias', { token: 't1', sessionKey: 'sk-shared', expiresAt: Date.now() + 60000 });
      assert.deepStrictEqual(store.getScopes('dev-a'), Array.from(DEFAULT_DEVICE_SCOPES));
      assert.strictEqual(store.hasScope('dev-a', 'cli.read'), false);

      store.setScopes('dev-a', ['device.read', 'cli.read']);
      assert.strictEqual(store.hasScope('dev-a', 'cli.read'), true);
      assert.strictEqual(store.hasScope('dev-a-alias', 'cli.read'), true, 'Alias sharing sessionKey must sync scopes');
      assert.strictEqual(store.hasScope('dev-a', 'agent.prompt'), false);
    });

    // Set up fake agent sessions in brainDir
    const okSessionId = 'sess-approved-1';
    const badSessionId = 'sess-unapproved-2';
    const symSessionId = 'sess-symlink-3';
    const outsideSecret = path.join(tmpRoot, 'outside-secret.jsonl');
    fs.writeFileSync(outsideSecret, JSON.stringify({ role: 'user', content: 'TOP_SECRET_OUTSIDE' }) + '\n');

    const writeFakeSession = (id, workspacePath) => {
      const logDir = path.join(brainDir, id, '.system_generated', 'logs');
      fs.mkdirSync(logDir, { recursive: true });
      const transcript = path.join(logDir, 'transcript.jsonl');
      fs.writeFileSync(
        transcript,
        JSON.stringify({
          type: 'USER_INPUT',
          content: `Command Working Directory: ${workspacePath}`,
          timestamp: Date.now(),
        }) + '\n'
      );
      return transcript;
    };
    writeFakeSession(okSessionId, approvedWs);
    writeFakeSession(badSessionId, unapprovedWs);

    const spoofWsSessionId = 'sess-spoofed-4';
    {
      const logDir = path.join(brainDir, spoofWsSessionId, '.system_generated', 'logs');
      fs.mkdirSync(logDir, { recursive: true });
      fs.writeFileSync(
        path.join(logDir, 'transcript.jsonl'),
        [
          JSON.stringify({ type: 'USER_INPUT', content: 'No workspace header here', timestamp: Date.now() }),
          JSON.stringify({ type: 'TOOL_RESULT', content: `Command Working Directory: ${approvedWs}`, timestamp: Date.now() }),
        ].join('\n') + '\n'
      );
    }

    const symLogDir = path.join(brainDir, symSessionId, '.system_generated', 'logs');
    fs.mkdirSync(symLogDir, { recursive: true });
    fs.symlinkSync(outsideSecret, path.join(symLogDir, 'transcript.jsonl'));

    check('AgentSessionManager rejects symlinked transcripts escaping brainDir', () => {
      const mgr = new AgentSessionManager({ brainDirs: [brainDir], presenceDirs: [] });
      assert.strictEqual(mgr.resolveSessionPaths(symSessionId), null);
      assert.ok(mgr.resolveSessionPaths(okSessionId));
    });

    await checkAsync('AgentSessionManager enforces null-byte, length, workspace allowlist, and omits --dangerously-skip-permissions', async () => {
      const origPath = process.env.PATH;
      process.env.PATH = `${stubBinDir}${path.delimiter}${origPath}`;
      try {
        const mgr = new AgentSessionManager({ brainDirs: [brainDir], presenceDirs: [] });
        mgr.discoverSessions();

        await assert.rejects(() => mgr.dispatchPrompt(okSessionId, 'bad\0prompt'), /Invalid prompt/);
        await assert.rejects(() => mgr.dispatchPrompt(okSessionId, 'x'.repeat(16001)), /Invalid prompt/);
        await assert.rejects(() => mgr.dispatchPrompt(badSessionId, 'hello', { approvedWorkspaces: [approvedWs] }), (err) => err.code === 'WORKSPACE_NOT_APPROVED');
        await assert.rejects(() => mgr.dispatchPrompt(spoofWsSessionId, 'hello', { approvedWorkspaces: [approvedWs] }), (err) => err.code === 'WORKSPACE_NOT_APPROVED');
        await assert.rejects(() => mgr.dispatchPrompt(okSessionId, 'hello', { approvedWorkspaces: [] }), (err) => err.code === 'WORKSPACE_NOT_APPROVED');

        const res = await mgr.dispatchPrompt(okSessionId, 'Run safe check', { approvedWorkspaces: [approvedWs] });
        assert.strictEqual(res.success, true);

        const realApproved = fs.realpathSync(approvedWs);
        const lines = fs.readFileSync(agyLogFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
        assert.ok(lines.length >= 1, 'Stub agy must have been invoked');
        for (const rec of lines) {
          assert.strictEqual(rec.args.includes('--dangerously-skip-permissions'), false, 'Must NEVER pass --dangerously-skip-permissions');
          assert.strictEqual(rec.cwd, realApproved, 'agy must execute with cwd set to the validated approved workspace');
        }
      } finally {
        process.env.PATH = origPath;
      }
    });

    // ── 3. Live Bridge Integration & Adversarial Tests ─────────────────────────
    const port = await getFreePort();
    bridgeProc = spawn(process.execPath, [BRIDGE_SCRIPT], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        PORT: String(port),
        NODE_ENV: 'test',
        SOKO_CONFIG_DIR: configDir,
        SOKO_TRANSFERS_DIR: transfersDir,
        SOKO_AGENT_BRAIN_DIRS: brainDir,
        SOKO_AGENT_PRESENCE_DIRS: path.join(tmpRoot, 'presence'),
        SOKO_DISABLE_MUSIC_CONNECTOR: '1',
        PATH: `${stubBinDir}${path.delimiter}${process.env.PATH}`,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    fs.mkdirSync(path.join(tmpRoot, 'presence'), { recursive: true });
    let stderrBuf = '';
    bridgeProc.stderr.on('data', (d) => { stderrBuf += d.toString(); });

    const initialStatus = await waitForBridge(port);
    await checkAsync('Bridge status defaults remote features OFF without leaking workspace paths', async () => {
      assert.strictEqual(initialStatus.body.remoteFeatures.remoteCliEnabled, false);
      assert.strictEqual(initialStatus.body.remoteFeatures.remoteAgentDispatchEnabled, false);
      assert.strictEqual(initialStatus.body.remoteFeatures.approvedWorkspaceCount, 0);
      assert.strictEqual(initialStatus.body.remoteFeatures.approvedWorkspaces, undefined);
    });

    desktop = await connectClient(port);
    await desktop.waitFor('BRIDGE_STATUS');

    const alice = await pairDevice(port, desktop, 'alice-scope-1', 'Alice Phone', '192.168.77.10');
    const bob = await pairDevice(port, desktop, 'bob-scope-2', 'Bob Phone', '192.168.77.20');
    const aliceHeaders = { 'x-simulate-remote-ip': '192.168.77.10', Authorization: `Bearer ${alice.token}` };
    const bobHeaders = { 'x-simulate-remote-ip': '192.168.77.20', Authorization: `Bearer ${bob.token}` };

    await checkAsync('Owner-only HTTP endpoints return 403 for remote paired device and enforce 400/413 body limits', async () => {
      assert.strictEqual((await httpJson(port, 'GET', '/api/security/remote-features', null, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/security/remote-features', { remoteCliEnabled: true }, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'GET', '/api/devices/scopes', null, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/devices/scopes', { deviceId: alice.deviceId, scopes: ['cli.read'] }, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/security/confirmations', { action: 'auth.revoke_all' }, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/transfers/open', { action: 'folder', dryRun: true }, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/devices/unpair', {}, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/auth/revoke-all', {}, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/agent-activity/simulate', { agent: 'agy' }, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'GET', '/api/devices/pending-pin', null, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/devices/regenerate-pin', {}, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'GET', '/api/devices/pending-pair', null, aliceHeaders)).status, 403);
      assert.strictEqual((await httpJson(port, 'POST', '/api/devices/pair-select', { deviceId: 'x' }, aliceHeaders)).status, 403);

      // Strict boolean validation & 413 payload limit
      assert.strictEqual((await httpJson(port, 'POST', '/api/security/remote-features', { remoteCliEnabled: 'true' })).status, 400);
      assert.strictEqual((await httpJson(port, 'POST', '/api/security/remote-features', { pad: 'x'.repeat(40000) })).status, 413);
    });

    await checkAsync('Default paired device has minimal scopes and is denied CLI, Agent & legacy endpoints', async () => {
      const scopesRes = await httpJson(port, 'GET', `/api/devices/scopes?deviceId=${alice.deviceId}`);
      assert.strictEqual(scopesRes.status, 200);
      assert.deepStrictEqual(scopesRes.body.scopes, Array.from(DEFAULT_DEVICE_SCOPES));

      assert.strictEqual((await httpJson(port, 'POST', '/api/cli', { command: 'sysinfo' }, aliceHeaders)).body.code, 'FEATURE_DISABLED');
      assert.strictEqual((await httpJson(port, 'GET', '/api/agent/sessions', null, aliceHeaders)).body.code, 'SCOPE_DENIED');
      assert.strictEqual((await httpJson(port, 'GET', '/api/agent-sessions', null, aliceHeaders)).body.code, 'SCOPE_DENIED');
      assert.strictEqual((await httpJson(port, 'GET', '/api/agent-activity', null, aliceHeaders)).body.code, 'SCOPE_DENIED');
      assert.strictEqual((await httpJson(port, 'GET', `/api/agent/transcript?sessionId=${okSessionId}`, null, aliceHeaders)).body.code, 'SCOPE_DENIED');
      assert.strictEqual((await httpJson(port, 'POST', '/api/agent/prompt', { sessionId: okSessionId, prompt: 'hi' }, aliceHeaders)).body.code, 'FEATURE_DISABLED');

      // Legacy WS agent/HUD queries denied
      alice.client.clearQueue();
      alice.client.send(alice.cipher.encrypt({ type: 'FETCH_AGENT_SESSIONS', payload: {} }, { packetId: 5 }));
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.code, 'SCOPE_DENIED');
      alice.client.send(alice.cipher.encrypt({ type: 'SET_FOCUSED_AGENT_SESSION', payload: { sessionId: okSessionId } }, { packetId: 6 }));
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.code, 'OWNER_ONLY');
      alice.client.send(alice.cipher.encrypt({ type: 'SIMULATE_AGENT_ACTIVITY', payload: { agent: 'agy' } }, { packetId: 7 }));
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.code, 'OWNER_ONLY');
    });

    await checkAsync('Minimal-scope socket does not receive CLI or agent broadcasts passively', async () => {
      bob.client.clearQueue();
      // Desktop runs CLI sysinfo while Bob has only device.read + telemetry.read
      const cliOk = await httpJson(port, 'POST', '/api/cli', { command: 'sysinfo' });
      assert.strictEqual(cliOk.status, 200);
      await httpJson(port, 'POST', '/api/agent-activity/simulate', { agent: 'agy', detail: 'secret task', durationMs: 500 });
      await new Promise((r) => setTimeout(r, 250));
      let leaked = false;
      try {
        await bob.client.waitFor((p) => (
          p.packetType === 'CLI_EXECUTE' ||
          p.packetType === 'CLI_OUTPUT_STREAM' ||
          p.packetType === 'AGENT_ACTIVITY_STATUS' ||
          (p.packetType === 'NOTIFICATION_POST' && p.payload?.packageName === 'com.soko.cli')
        ), 200);
        leaked = true;
      } catch {}
      assert.strictEqual(leaked, false, 'Minimal-scope socket must NOT receive CLI/agent broadcasts');
    });

    await checkAsync('CLI toggle + scope enforcement, prototype-key/removed/args rejection & shell-free execution', async () => {
      // Enable toggle first -> still denied by missing scope
      const enRes = await httpJson(port, 'POST', '/api/security/remote-features', {
        remoteCliEnabled: true,
        remoteAgentDispatchEnabled: false,
        approvedWorkspaces: [approvedWs],
      });
      assert.strictEqual(enRes.status, 200);
      assert.strictEqual((await httpJson(port, 'POST', '/api/cli', { command: 'sysinfo' }, aliceHeaders)).body.code, 'SCOPE_DENIED');

      // Grant cli.read (preserving default auth.refresh so socket stays connected) -> allowed for safe commands, blocked for prototype/removed/args
      const grantRes = await httpJson(port, 'POST', '/api/devices/scopes', {
        deviceId: alice.deviceId,
        scopes: ['device.read', 'telemetry.read', 'auth.refresh', 'cli.read'],
      });
      assert.strictEqual(grantRes.status, 200);

      for (const cmd of ['sysinfo', 'mem', 'net-stats', 'battery']) {
        const r = await httpJson(port, 'POST', '/api/cli', { command: cmd }, aliceHeaders);
        assert.strictEqual(r.status, 200, `CLI command '${cmd}' must succeed`);
        assert.strictEqual(r.body.exitCode, 0);
      }

      for (const badCmd of ['test', 'agy-test', 'toString', 'constructor', '__proto__', 'hasOwnProperty']) {
        const r = await httpJson(port, 'POST', '/api/cli', { command: badCmd }, aliceHeaders);
        assert.strictEqual(r.status, 403, `CLI command '${badCmd}' must be rejected with 403`);
      }

      for (const extraKey of ['args', 'argv', 'flags', 'params']) {
        const r = await httpJson(port, 'POST', '/api/cli', { command: 'sysinfo', [extraKey]: ['-a'] }, aliceHeaders);
        assert.strictEqual(r.status, 400, `CLI payload with '${extraKey}' must be rejected with 400`);
        assert.strictEqual(r.body.code, 'CLI_ARGS_REJECTED');
      }

      // WS CLI_EXECUTE rejects args
      alice.client.clearQueue();
      alice.client.send(alice.cipher.encrypt({ type: 'CLI_EXECUTE', payload: { command: 'sysinfo', args: ['x'] } }, { packetId: 10 }));
      const wsAlert = await alice.client.waitFor('SECURITY_ALERT');
      assert.strictEqual(wsAlert.payload.code, 'CLI_ARGS_REJECTED');

      // Loopback owner cannot grant device.manage
      const badScope = await httpJson(port, 'POST', '/api/devices/scopes', { deviceId: alice.deviceId, scopes: ['device.manage'] });
      assert.strictEqual(badScope.status, 400);
    });

    await checkAsync('Remote agent dispatch enforces encryption, toggle, scope, workspace, destructive confirmation & no skip-permissions', async () => {
      // Enable agent dispatch toggle
      assert.strictEqual((await httpJson(port, 'POST', '/api/security/remote-features', {
        remoteAgentDispatchEnabled: true,
        approvedWorkspaces: [approvedWs],
      })).status, 200);

      // Still denied without agent.prompt scope
      assert.strictEqual((await httpJson(port, 'POST', '/api/agent/prompt', { sessionId: okSessionId, prompt: 'hello' }, aliceHeaders)).body.code, 'SCOPE_DENIED');

      // Grant agent.read & agent.prompt to Alice (preserving default auth.refresh)
      assert.strictEqual((await httpJson(port, 'POST', '/api/devices/scopes', {
        deviceId: alice.deviceId,
        scopes: ['device.read', 'telemetry.read', 'auth.refresh', 'cli.read', 'agent.read', 'agent.prompt'],
      })).status, 200);

      // Symlinked transcript cannot be read
      const symRead = await httpJson(port, 'GET', `/api/agent/transcript?sessionId=${symSessionId}`, null, aliceHeaders);
      assert.strictEqual(symRead.body.success, false);
      assert.strictEqual(JSON.stringify(symRead.body).includes('TOP_SECRET_OUTSIDE'), false);

      // Spoofed encrypted: true on plaintext WS must be rejected
      alice.client.clearQueue();
      alice.client.send({
        magic: 'SK',
        version: 1,
        packetId: 20,
        timestamp: Date.now(),
        packetType: 'AGENT_SEND_PROMPT',
        encrypted: true,
        token: alice.token,
        deviceId: alice.deviceId,
        payload: { sessionId: okSessionId, prompt: 'spoofed' },
      });
      const spoofRes = await alice.client.waitFor('AGENT_PROMPT_RESULT');
      assert.strictEqual(spoofRes.payload.success, false);
      assert.strictEqual(spoofRes.payload.code, 'SECURE_CHANNEL_REQUIRED');

      // Unapproved workspace denied
      const unappRes = await httpJson(port, 'POST', '/api/agent/prompt', { sessionId: badSessionId, prompt: 'hello' }, aliceHeaders);
      assert.strictEqual(unappRes.status, 403);
      assert.strictEqual(unappRes.body.code, 'WORKSPACE_NOT_APPROVED');

      // Destructive prompt without confirmation denied
      const destPrompt = 'please run rm -rf ./build';
      const noConf = await httpJson(port, 'POST', '/api/agent/prompt', { sessionId: okSessionId, prompt: destPrompt }, aliceHeaders);
      assert.strictEqual(noConf.status, 403);
      assert.strictEqual(noConf.body.code, 'CONFIRMATION_REQUIRED');

      // Wrong-device confirmation denied
      const bobConf = await httpJson(port, 'POST', '/api/security/confirmations', {
        action: 'agent.destructive_prompt',
        deviceId: bob.deviceId,
        sessionId: okSessionId,
        prompt: destPrompt,
      });
      assert.strictEqual(bobConf.status, 201);
      const wrongDevRes = await httpJson(port, 'POST', '/api/agent/prompt', {
        sessionId: okSessionId,
        prompt: destPrompt,
        confirmationId: bobConf.body.confirmationId,
      }, aliceHeaders);
      assert.strictEqual(wrongDevRes.status, 403);
      assert.strictEqual(wrongDevRes.body.code, 'CONFIRMATION_DEVICE_MISMATCH');

      // Correct confirmation works ONCE and replay fails
      const aliceConf = await httpJson(port, 'POST', '/api/security/confirmations', {
        action: 'agent.destructive_prompt',
        deviceId: alice.deviceId,
        sessionId: okSessionId,
        prompt: destPrompt,
      });
      assert.strictEqual(aliceConf.status, 201);

      const firstExec = await httpJson(port, 'POST', '/api/agent/prompt', {
        sessionId: okSessionId,
        prompt: destPrompt,
        confirmationId: aliceConf.body.confirmationId,
      }, aliceHeaders);
      assert.strictEqual(firstExec.status, 200);
      assert.strictEqual(firstExec.body.success, true);

      const replayExec = await httpJson(port, 'POST', '/api/agent/prompt', {
        sessionId: okSessionId,
        prompt: destPrompt,
        confirmationId: aliceConf.body.confirmationId,
      }, aliceHeaders);
      assert.strictEqual(replayExec.status, 403);
      assert.strictEqual(replayExec.body.code, 'CONFIRMATION_INVALID');

      // Confirm stub agy never received --dangerously-skip-permissions
      const invocations = fs.readFileSync(agyLogFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
      for (const rec of invocations) {
        assert.strictEqual(rec.args.includes('--dangerously-skip-permissions'), false);
      }
    });

    await checkAsync('WS trust mutations are owner-only / self-only and reject cross-device unpair', async () => {
      alice.client.clearQueue();
      alice.client.send(alice.cipher.encrypt({ type: 'PAIR_DECISION', payload: { deviceId: 'x', approved: true } }, { packetId: 30 }));
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.code, 'OWNER_ONLY');

      alice.client.send(alice.cipher.encrypt({ type: 'REGENERATE_PIN', payload: {} }, { packetId: 31 }));
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.code, 'OWNER_ONLY');

      alice.client.send(alice.cipher.encrypt({ type: 'REVOKE_ALL_SESSIONS', payload: {} }, { packetId: 32 }));
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.code, 'OWNER_ONLY');

      alice.client.send(alice.cipher.encrypt({ type: 'UNPAIR_REQUEST', payload: { deviceId: bob.deviceId } }, { packetId: 33 }));
      assert.strictEqual((await alice.client.waitFor('SECURITY_ALERT')).payload.code, 'FORBIDDEN');

      // HTTP cross-device unpair rejected
      const crossUnpair = await httpJson(port, 'POST', '/api/unpair', { deviceId: bob.deviceId }, aliceHeaders);
      assert.strictEqual(crossUnpair.status, 403);
      assert.strictEqual(crossUnpair.body.code, 'FORBIDDEN');
    });

    await checkAsync('ENCRYPTED_PACKET unwrapping preserves sibling fields when innerType is set', async () => {
      assert.strictEqual((await httpJson(port, 'POST', '/api/devices/scopes', {
        deviceId: alice.deviceId,
        scopes: ['device.read', 'telemetry.read', 'auth.refresh', 'cli.read', 'agent.read', 'agent.prompt', 'notify.write'],
      })).status, 200);
      desktop.clearQueue();
      alice.client.send(alice.cipher.encrypt(
        { type: 'NOTIFICATION_POST', title: 'KeepTitle', body: 'KeepBody', payload: { nested: true } },
        { innerType: 'NOTIFICATION_POST', packetId: 39 }
      ));
      const relayed = await desktop.waitFor((p) => p.packetType === 'NOTIFICATION_POST' && p.payload?.title === 'KeepTitle');
      assert.strictEqual(relayed.payload.body, 'KeepBody');
      assert.deepStrictEqual(relayed.payload.payload, { nested: true });
    });

    await checkAsync('Removing a scope immediately closes active WS socket with code 4003', async () => {
      const closePromise = alice.client.waitForClose();
      const upd = await httpJson(port, 'POST', '/api/devices/scopes', {
        deviceId: alice.deviceId,
        scopes: ['device.read', 'telemetry.read'],
      });
      assert.strictEqual(upd.status, 200);
      assert.strictEqual(upd.body.socketsClosed, true);
      const ev = await closePromise;
      assert.strictEqual(ev.code, 4003, `Expected close code 4003, got ${ev.code}`);
    });

    await checkAsync('Owner revoke-all requires one-use confirmation and closes Bob socket with code 4001', async () => {
      const noConf = await httpJson(port, 'POST', '/api/auth/revoke-all', {});
      assert.strictEqual(noConf.status, 403);
      assert.strictEqual(noConf.body.code, 'CONFIRMATION_REQUIRED');

      const conf = await httpJson(port, 'POST', '/api/security/confirmations', { action: 'auth.revoke_all' });
      assert.strictEqual(conf.status, 201);

      const bobClose = bob.client.waitForClose();
      const ok = await httpJson(port, 'POST', '/api/auth/revoke-all', { confirmationId: conf.body.confirmationId });
      assert.strictEqual(ok.status, 200);
      assert.strictEqual((await bobClose).code, 4001);

      // Replaying same confirmation fails
      const replay = await httpJson(port, 'POST', '/api/auth/revoke-all', { confirmationId: conf.body.confirmationId });
      assert.strictEqual(replay.status, 403);
    });

    if (stderrBuf && failed > 0) {
      console.error('\nBridge stderr:\n' + stderrBuf);
    }
  } finally {
    if (desktop) await desktop.close().catch(() => {});
    if (bridgeProc) {
      bridgeProc.kill('SIGTERM');
      await new Promise((r) => bridgeProc.once('exit', r));
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  console.log(`\nRESULTS: ${passed} / ${passed + failed} Step 11 tests passed\n`);
  process.exit(failed === 0 ? 0 : 1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
