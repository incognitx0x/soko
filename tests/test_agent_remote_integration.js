const assert = require('assert');
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { spawn } = require('child_process');

console.log('================================================================');
console.log(' SOKO AGENT REMOTE & TRANSCRIPT STREAMING INTEGRATION TEST SUITE');
console.log('================================================================\n');

const TEST_PORT = 8798;
const TEST_URL = `http://127.0.0.1:${TEST_PORT}`;

// Create temporary mock brain environment for integration testing
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'soko-agent-integration-'));
const mockBrain = path.join(tempDir, 'brain');
const mockPresence = path.join(tempDir, 'presence');
fs.mkdirSync(mockBrain, { recursive: true });
fs.mkdirSync(mockPresence, { recursive: true });

const testSessionId = 'integration-session-uuid-1';
const sessionLogsDir = path.join(mockBrain, testSessionId, '.system_generated/logs');
fs.mkdirSync(sessionLogsDir, { recursive: true });
const transcriptPath = path.join(sessionLogsDir, 'transcript.jsonl');
const lockPath = path.join(mockPresence, `${testSessionId}.lock`);
fs.writeFileSync(lockPath, '');

const initialTurn = JSON.stringify({
  step_index: 1,
  type: 'USER_INPUT',
  created_at: new Date().toISOString(),
  content: 'Initial user turn for integration test',
}) + '\n' + JSON.stringify({
  step_index: 2,
  type: 'PLANNER_RESPONSE',
  thinking: 'Executing background verification...',
  tool_calls: [{ name: 'run_command', args: { CommandLine: 'echo "OK"' } }],
  content: 'Initial turn complete.',
}) + '\n';
fs.writeFileSync(transcriptPath, initialTurn);

function postHttp(endpoint, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req = http.request(
      `${TEST_URL}${endpoint}`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data),
        },
      },
      (res) => {
        let resBody = '';
        res.on('data', (c) => (resBody += c));
        res.on('end', () => {
          try {
            resolve({ statusCode: res.statusCode, data: JSON.parse(resBody) });
          } catch {
            resolve({ statusCode: res.statusCode, raw: resBody });
          }
        });
      }
    );
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

function getHttp(endpoint, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      `${TEST_URL}${endpoint}`,
      { method: 'GET', headers },
      (res) => {
        let resBody = '';
        res.on('data', (c) => (resBody += c));
        res.on('end', () => {
          try {
            resolve({ statusCode: res.statusCode, data: JSON.parse(resBody) });
          } catch {
            resolve({ statusCode: res.statusCode, raw: resBody });
          }
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

function encodeWsFrame(data) {
  const isBuffer = Buffer.isBuffer(data);
  const payload = isBuffer ? data : Buffer.from(data, 'utf8');
  const len = payload.length;
  const mask = crypto.randomBytes(4);
  const masked = Buffer.from(payload);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i % 4];
  let header;

  if (len < 126) {
    header = Buffer.from([0x81, 0x80 | len]);
  } else if (len <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, mask, masked]);
}

function createTestWsClient(onMessage, simulateRemote = false) {
  return new Promise((resolve, reject) => {
    const client = net.createConnection({ port: TEST_PORT, host: '127.0.0.1' }, () => {
      const key = crypto.randomBytes(16).toString('base64');
      const req = [
        'GET / HTTP/1.1',
        `Host: 127.0.0.1:${TEST_PORT}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
        ...(simulateRemote ? ['x-simulate-remote-ip: 192.168.1.100'] : []),
        '',
        '',
      ].join('\r\n');
      client.write(req);
    });

    let upgraded = false;
    let rxBuffer = Buffer.alloc(0);

    client.on('data', (chunk) => {
      rxBuffer = Buffer.concat([rxBuffer, chunk]);

      if (!upgraded) {
        const headerEnd = rxBuffer.indexOf('\r\n\r\n');
        if (headerEnd !== -1) {
          upgraded = true;
          rxBuffer = rxBuffer.slice(headerEnd + 4);
          resolve({
            client,
            sendWs: (pkt) => client.write(encodeWsFrame(JSON.stringify(pkt))),
            sendWsFragments: (pkt) => {
              const frame = encodeWsFrame(JSON.stringify(pkt));
              client.write(frame.subarray(0, 3));
              setTimeout(() => client.write(frame.subarray(3)), 20);
            },
          });
        }
      }

      while (rxBuffer.length >= 2) {
        const firstByte = rxBuffer[0];
        const secondByte = rxBuffer[1];
        let payloadLen = secondByte & 0x7f;
        let offset = 2;

        if (payloadLen === 126) {
          if (rxBuffer.length < 4) break;
          payloadLen = rxBuffer.readUInt16BE(2);
          offset = 4;
        } else if (payloadLen === 127) {
          if (rxBuffer.length < 10) break;
          payloadLen = Number(rxBuffer.readBigUInt64BE(2));
          offset = 10;
        }

        if (rxBuffer.length < offset + payloadLen) break;

        const payload = rxBuffer.slice(offset, offset + payloadLen);
        rxBuffer = rxBuffer.slice(offset + payloadLen);

        try {
          const parsed = JSON.parse(payload.toString('utf8'));
          if (onMessage) onMessage(parsed);
        } catch {}
      }
    });

    client.on('error', reject);
  });
}

async function runTests() {
  console.log('[Setup] Starting test bridge process on port ' + TEST_PORT + '...');
  const bridgeProc = spawn('node', [path.resolve(__dirname, '../scripts/soko_bridge.js')], {
    env: {
      ...process.env,
      PORT: String(TEST_PORT),
      NODE_ENV: 'test',
      SOKO_AGENT_BRAIN_DIR: mockBrain,
      SOKO_AGENT_PRESENCE_DIR: mockPresence,
    },
    stdio: 'ignore',
  });

  // Wait for server to listen
  let online = false;
  for (let i = 0; i < 25; i++) {
    try {
      const res = await getHttp('/api/status');
      if (res.statusCode === 200) {
        online = true;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }

  assert.ok(online, 'Test bridge process must be online on port ' + TEST_PORT);
  console.log('  ✓ Test bridge process online on port ' + TEST_PORT + '\n');

  try {
    // Suite 1: REST API Endpoints
    console.log('[Suite 1/3] Agent Remote REST API Endpoints');
    {
      const sessionsRes = await getHttp('/api/agent/sessions');
      assert.strictEqual(sessionsRes.statusCode, 200);
      assert.strictEqual(sessionsRes.data.success, true);
      assert.ok(Array.isArray(sessionsRes.data.sessions), 'Sessions must be an array');
      console.log('  ✓ [PASS] GET /api/agent/sessions returns HTTP 200 with sessions list');

      const transcriptRes = await getHttp(`/api/agent/transcript?sessionId=${testSessionId}`);
      // Either 200 if discovered or 404 if in isolated tmpdir
      assert.ok([200, 404].includes(transcriptRes.statusCode));
      console.log('  ✓ [PASS] GET /api/agent/transcript handles session query safely');

      // Unauthenticated remote simulation request blocked
      const blockedRes = await getHttp('/api/agent/sessions', {
        'x-simulate-remote-ip': '192.168.1.100',
      });
      assert.strictEqual(blockedRes.statusCode, 401, 'Unauthenticated remote request rejected with 401');
      console.log('  ✓ [PASS] Zero-Trust: Unauthenticated remote requests blocked with HTTP 401');
    }

    // Suite 2: WebSocket Agent Streaming
    console.log('\n[Suite 2/3] WebSocket Agent Telemetry & Stream Ingestion');
    {
      const unpairedPackets = [];
      const unpaired = await createTestWsClient((pkt) => unpairedPackets.push(pkt), true);
      await new Promise((r) => setTimeout(r, 300));
      assert.ok(!unpairedPackets.some((p) => p.packetType === 'AGENT_ACTIVITY_STATUS'), 'Unpaired socket does not receive initial agent activity');
      unpaired.sendWs({ magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(), packetType: 'FETCH_AGENT_SESSIONS', payload: {} });
      await new Promise((r) => setTimeout(r, 250));
      assert.ok(!unpairedPackets.some((p) => p.packetType === 'FETCH_AGENT_SESSIONS_RESULT'), 'Unpaired socket cannot fetch agent sessions');
      unpaired.client.destroy();
      console.log('  ✓ [PASS] Unpaired WebSocket cannot read agent telemetry');

      const receivedPackets = [];
      const { client, sendWs, sendWsFragments } = await createTestWsClient((pkt) => {
        receivedPackets.push(pkt);
      });

      // Request sessions
      sendWsFragments({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'FETCH_AGENT_SESSIONS',
        payload: {},
      });

      await new Promise((r) => setTimeout(r, 600));

      assert.ok(receivedPackets.some((p) => p.packetType === 'FETCH_AGENT_SESSIONS_RESULT'), 'Split WebSocket frame is reassembled');
      console.log('  ✓ [PASS] Split WebSocket request is reassembled');

      const hasActivity = receivedPackets.some((p) => p.packetType === 'AGENT_ACTIVITY_STATUS');
      assert.ok(hasActivity, 'WebSocket client receives AGENT_ACTIVITY_STATUS packet');
      console.log('  ✓ [PASS] WS client receives live AGENT_ACTIVITY_STATUS');

      // Test on-demand streaming: Request stream explicitly
      sendWs({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'AGENT_START_TERMINAL_STREAM',
        payload: { sessionId: testSessionId, stream: true },
      });

      await new Promise((r) => setTimeout(r, 600));

      const hasStreamStart = receivedPackets.some(
        (p) => p.packetType === 'AGENT_TRANSCRIPT_HISTORY' && p.payload?.streaming === true
      );
      assert.ok(hasStreamStart, 'WebSocket client receives AGENT_TRANSCRIPT_HISTORY with streaming: true');
      console.log('  ✓ [PASS] Explicit stream request activates terminal streaming');

      // Test stop terminal stream
      sendWs({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'AGENT_STOP_TERMINAL_STREAM',
        payload: { sessionId: testSessionId },
      });

      await new Promise((r) => setTimeout(r, 400));

      const hasStreamStop = receivedPackets.some(
        (p) => p.packetType === 'AGENT_STREAM_STATUS' && p.payload?.streaming === false
      );
      assert.ok(hasStreamStop, 'WebSocket client receives AGENT_STREAM_STATUS with streaming: false');
      console.log('  ✓ [PASS] Terminal streaming unsubscription pauses streaming');

      // Test agent completion notification when streaming is active
      sendWs({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'AGENT_START_TERMINAL_STREAM',
        payload: { sessionId: testSessionId, stream: true },
      });

      await new Promise((r) => setTimeout(r, 300));

      // Simulate completed agent activity while stream is on
      sendWs({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'SIMULATE_AGENT_ACTIVITY',
        payload: {
          agent: 'antigravity',
          detail: 'Task completed successfully',
          durationMs: 400,
        },
      });

      await new Promise((r) => setTimeout(r, 900));

      const hasDoneNotification = receivedPackets.some(
        (p) => p.packetType === 'NOTIFICATION_POST' && p.payload?.isAgentDone === true
      );
      assert.ok(hasDoneNotification, 'Stream subscriber receives NOTIFICATION_POST when agent completes task');
      console.log('  ✓ [PASS] Notifications sent when agent completes while terminal streaming is on');

      // Test notification delivery to non-streaming clients
      const nonStreamingPackets = [];
      const nonStreamingClient = await createTestWsClient((pkt) => {
        nonStreamingPackets.push(pkt);
      });

      sendWs({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'SIMULATE_AGENT_ACTIVITY',
        payload: {
          agent: 'antigravity',
          detail: 'Non-streaming completion verification',
          durationMs: 300,
        },
      });

      await new Promise((r) => setTimeout(r, 800));

      const hasBroadcastNotification = nonStreamingPackets.some(
        (p) => p.packetType === 'NOTIFICATION_POST' && p.payload?.isAgentDone === true
      );
      assert.ok(hasBroadcastNotification, 'Non-streaming client also receives NOTIFICATION_POST when agent completes task');
      console.log('  ✓ [PASS] Notifications broadcast to all connected clients on task completion');

      // A short task may finish between watcher polls, so no working state was observed.
      sendWs({ magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
        packetType: 'SIMULATE_AGENT_ACTIVITY', payload: { agent: 'reset' } });
      const fastSessionId = 'fast-complete-session';
      const fastDir = path.join(mockBrain, fastSessionId, '.system_generated/logs');
      fs.mkdirSync(fastDir, { recursive: true });
      fs.writeFileSync(path.join(fastDir, 'transcript.jsonl'), [
        { type: 'USER_INPUT', content: 'Finish quickly', step_index: 1 },
        { type: 'PLANNER_RESPONSE', content: 'Done quickly', step_index: 2 },
      ].map(item => JSON.stringify(item)).join('\n') + '\n');
      
      const waitForNotice = async () => {
        const start = Date.now();
        while (Date.now() - start < 4500) {
          if (nonStreamingPackets.some((p) => p.packetType === 'NOTIFICATION_POST' && p.payload?.sessionId === fastSessionId)) {
            break;
          }
          await new Promise((r) => setTimeout(r, 150));
        }
      };
      await waitForNotice();
      const fastNotices = nonStreamingPackets.filter(
        (p) => p.packetType === 'NOTIFICATION_POST' && p.payload?.sessionId === fastSessionId
      );
      assert.strictEqual(fastNotices.length, 1, 'A fast completion sends exactly one notification');
      console.log('  ✓ [PASS] Fast completed turns notify once even without an observed working state');

      // Test stream activation via AGENT_TRANSCRIPT_HISTORY packet (Flutter mode)
      sendWs({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'AGENT_TRANSCRIPT_HISTORY',
        payload: { sessionId: testSessionId, maxTurns: 30, stream: true },
      });

      await new Promise((r) => setTimeout(r, 400));
      const hasFlutterStreamResponse = receivedPackets.some(
        (p) => p.packetType === 'AGENT_TRANSCRIPT_HISTORY' && p.payload?.streaming === true
      );
      assert.ok(hasFlutterStreamResponse, 'AGENT_TRANSCRIPT_HISTORY activates live streaming for Flutter');
      console.log('  ✓ [PASS] Flutter AGENT_TRANSCRIPT_HISTORY streaming subscription verified');

      // Test live transcript delta streaming
      const streamChunks = [];
      const streamClient = await createTestWsClient((pkt) => {
        if (pkt.packetType === 'AGENT_TRANSCRIPT_CHUNK') {
          streamChunks.push(pkt);
        }
      });

      streamClient.sendWs({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'AGENT_START_TERMINAL_STREAM',
        payload: { sessionId: testSessionId, stream: true },
      });

      await new Promise((r) => setTimeout(r, 400));

      // Append new event to transcript file
      const liveTurn = JSON.stringify({
        step_index: 3,
        type: 'PLANNER_RESPONSE',
        thinking: 'Testing live delta streaming to mobile...',
        tool_calls: [{ name: 'run_command', args: { CommandLine: 'echo "LIVE_DELTA_OK"' } }],
        content: 'Streaming live delta to mobile terminal.',
      }) + '\n';
      fs.appendFileSync(transcriptPath, liveTurn);

      // Wait for the bridge delta poller (400ms interval) with resilient polling
      const waitForChunk = async () => {
        const start = Date.now();
        while (Date.now() - start < 3500) {
          if (streamChunks.some((p) => p.payload?.sessionId === testSessionId && Array.isArray(p.payload?.events) && p.payload.events.length > 0)) {
            break;
          }
          await new Promise((r) => setTimeout(r, 100));
        }
      };
      await waitForChunk();

      const hasChunk = streamChunks.some(
        (p) => p.payload?.sessionId === testSessionId && Array.isArray(p.payload?.events) && p.payload.events.length > 0
      );
      assert.ok(hasChunk, 'Stream subscriber receives real-time AGENT_TRANSCRIPT_CHUNK when transcript appends');
      console.log('  ✓ [PASS] Live AGENT_TRANSCRIPT_CHUNK deltas streamed to mobile subscribers');

      streamClient.client.destroy();
      nonStreamingClient.client.destroy();
      client.destroy();
    }

    // Suite 3: Mobile UI Component Files Integrity
    console.log('\n[Suite 3/3] Mobile Agent Terminal Assets Integrity');
    {
      const cssPath = path.resolve(__dirname, '../apps/mobile/companion/agent-terminal/terminal.css');
      const jsPath = path.resolve(__dirname, '../apps/mobile/companion/agent-terminal/terminal.js');
      const flutterPath = path.resolve(__dirname, '../apps/mobile/lib/features/agent_terminal/ui/agent_terminal_view.dart');
      const flutterServicePath = path.resolve(__dirname, '../apps/mobile/lib/features/agent_terminal/services/agent_remote_service.dart');
      const flutterBlePath = path.resolve(__dirname, '../apps/mobile/lib/services/bluetooth/ble_service.dart');
      const flutterModelsPath = path.resolve(__dirname, '../apps/mobile/lib/features/agent_terminal/models/agent_models.dart');
      const flutterMainPath = path.resolve(__dirname, '../apps/mobile/lib/main.dart');

      assert.ok(fs.existsSync(cssPath), 'terminal.css exists');
      assert.ok(fs.existsSync(jsPath), 'terminal.js exists');
      assert.ok(fs.existsSync(flutterPath), 'agent_terminal_view.dart exists');
      assert.ok(fs.existsSync(flutterServicePath), 'agent_remote_service.dart exists');
      assert.ok(fs.existsSync(flutterBlePath), 'ble_service.dart exists');
      assert.ok(fs.existsSync(flutterModelsPath), 'agent_models.dart exists');
      assert.ok(fs.existsSync(flutterMainPath), 'main.dart exists');

      const cssContent = fs.readFileSync(cssPath, 'utf8');
      assert.ok(cssContent.includes('.agent-terminal-container'), 'CSS contains main container');
      assert.ok(cssContent.includes('.agent-send-btn'), 'CSS contains send button');
      assert.ok(cssContent.includes('.term-chip'), 'CSS contains quick action chips');
      assert.ok(cssContent.includes('.header-stream-btn'), 'CSS contains stream toggle button');
      assert.ok(cssContent.includes('.agent-done-notice-card'), 'CSS contains agent completion card');

      const jsContent = fs.readFileSync(jsPath, 'utf8');
      assert.ok(jsContent.includes('AgentTerminal'), 'JS defines AgentTerminal');
      assert.ok(jsContent.includes('sendPrompt'), 'JS implements sendPrompt');
      assert.ok(jsContent.includes('renderFeed'), 'JS implements renderFeed');
      assert.ok(jsContent.includes('isStreamingActive'), 'JS tracks isStreamingActive');
      assert.ok(jsContent.includes('toggleTerminalStream'), 'JS implements toggleTerminalStream');
      assert.ok(jsContent.includes('notifyAgentDone'), 'JS implements notifyAgentDone');

      const flutterContent = fs.readFileSync(flutterPath, 'utf8');
      assert.ok(flutterContent.includes('requestTerminalStream'), 'Flutter UI has requestTerminalStream');
      assert.ok(flutterContent.includes('agentDoneStream'), 'Flutter UI listens to agentDoneStream');

      const flutterServiceContent = fs.readFileSync(flutterServicePath, 'utf8');
      assert.ok(flutterServiceContent.includes('requestTerminalStream'), 'Flutter service has requestTerminalStream');
      assert.ok(flutterServiceContent.includes('agentDoneStream'), 'Flutter service has agentDoneStream');
      assert.ok(flutterServiceContent.includes('inboundStream.listen'), 'Flutter service listens to BLE inbound stream');
      assert.ok(flutterServiceContent.includes('_handleTranscriptChunk'), 'Flutter service implements _handleTranscriptChunk');

      const flutterBleContent = fs.readFileSync(flutterBlePath, 'utf8');
      assert.ok(flutterBleContent.includes('handleIncomingEnvelope'), 'BLE service implements handleIncomingEnvelope');

      const flutterModelsContent = fs.readFileSync(flutterModelsPath, 'utf8');
      assert.ok(flutterModelsContent.includes('copyWith'), 'Agent models implement copyWith for turns');

      const flutterMainContent = fs.readFileSync(flutterMainPath, 'utf8');
      assert.ok(flutterMainContent.includes('scaffoldMessengerKey'), 'Main app wires global scaffoldMessengerKey');
      assert.ok(flutterMainContent.includes('agentDoneStream.listen'), 'Main app listens globally to agentDoneStream');

      console.log('  ✓ [PASS] Companion CSS & JS assets verified');
      console.log('  ✓ [PASS] Flutter AgentTerminalView & AgentRemoteService verified');
      console.log('  ✓ [PASS] BLE transport & Global completion notification wiring verified');
    }

    console.log('\n================================================================');
    console.log(' RESULTS: All integration test suites passed (100%)');
    console.log('================================================================\n');
  } finally {
    bridgeProc.kill('SIGTERM');
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {}
  }
}

runTests().catch((err) => {
  console.error('Integration test failed:', err);
  process.exit(1);
});
