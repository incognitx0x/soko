#!/usr/bin/env node

/**
 * ==============================================================================
 * Soko Universal Connection Bridge (Node.js)
 * 
 * Provides live duplex WebSocket and HTTP REST conduits between:
 * 1. Desktop Dynamic Island HUD (React / Tauri / Vite)
 * 2. Mobile Companion App / Android APK (WebView or browser)
 * 
 * Features:
 * - Real-time notification mirroring over Wi-Fi / Hotspot / LAN
 * - Serves glassmorphic Mobile Companion Web UI on GET /
 * - Replay-resistant packet framing (SK magic bytes)
 * - Bi-directional heartbeat health monitoring (HEARTBEAT_PING/PONG)
 * - Real-time remote CLI execution and output streaming
 * - High-speed hotspot file streaming with:
 *     * Instant cancellation & cleanup (removes .part files)
 *     * Automatic retry
 *     * Real binary file upload endpoint (/api/upload)
 * - Safe port fallback (defaults to 8766 to avoid conflicts with 8765)
 * ==============================================================================
 */

const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { spawn, exec, execSync, execFile } = require('child_process');
const { parseCodexActivity, readCodexActivityTail } = require('./codex_activity');
const {
  resolveUploadPolicy,
  parseStrictContentLength,
  validateUploadSha256,
  compareSha256TimingSafe,
  createUploadAdmissionController,
  ensureSafeTransfersDir,
  openUniqueTempFile,
  finalizeUploadedFileSafe,
  cleanupOrphanedUploadTemps,
} = require('./upload_policy');
const {
  validateRequestedScopes,
  loadRemoteFeatures,
  saveRemoteFeatures,
  isDestructivePrompt,
  sha256Hex,
  createConfirmationManager,
} = require('./capability_policy');
const { WebSocketServer } = require('ws');

const WebSocketState = {
  CONNECTING: 0,
  OPEN: 1,
  CLOSING: 2,
  CLOSED: 3,
};
const WebSocket = global.WebSocket || WebSocketState;

// Rolling File Logger with 10MB bounds and historical file retention (.1, .2, .3)
let bridgeLogger = null;
try {
  const { RollingFileLogger } = require(path.resolve(__dirname, '../packages/logger'));
  bridgeLogger = new RollingFileLogger({
    appName: 'soko',
    filename: 'soko_bridge.log',
    maxFileSizeBytes: 10 * 1024 * 1024,
    maxHistoryFiles: 3,
  });
  bridgeLogger.attachConsole();
} catch (err) {
  // Graceful fallback if logger cannot be initialized
}

const {
  TrustStore,
  RateLimiter,
  FixedWindowLimiter,
  CorsHardener,
  TokenManager,
  TlsEngine,
  EnvelopeCipher,
  KeyExchange,
  SasPin,
  CertFingerprint,
  ReplayGuard,
  safeEqualStrings,
  resolveConfigDir,
  getSecurityPaths,
  DEFAULT_TOKEN_TTL_MS,
} = require(path.resolve(__dirname, '../packages/security'));

const {
  MdnsAdvertiser,
  buildDiscoveryMetadata,
  handleDiscoveryHttpRequest,
  createPairingPayload,
  parsePairingPayload,
  generateQrSvg,
  resolveNetworkInterfaces,
} = require(path.resolve(__dirname, '../packages/discovery'));

let mdnsAdvertiser = null;

// Agent Remote & Transcript Streaming Engine
let agentSessionManager = null;
try {
  const { AgentSessionManager } = require(path.resolve(__dirname, '../packages/agent-remote'));
  agentSessionManager = new AgentSessionManager();
} catch (err) {
  console.warn('[Bridge] AgentSessionManager load notice:', err.message);
}
const activeSessionCursors = new Map(); // sessionId -> byteOffset
const activeSubscribedSessions = new Set(); // Set of sessionIds subscribed by clients
// Agent Terminal Streaming Subscribers: sessionId -> Set<WebSocket>
const activeStreamSubscribers = new Map();
const notifiedAgentCompletions = new Map(); // sessionId -> completed transcript revision
let completionBaselineInitialized = false;

function addStreamSubscriber(sessionId, socket) {
  if (!sessionId || !socket) return;
  activeSubscribedSessions.add(sessionId);
  if (!activeStreamSubscribers.has(sessionId)) {
    activeStreamSubscribers.set(sessionId, new Set());
  }
  activeStreamSubscribers.get(sessionId).add(socket);
  if (!socket.streamingSessionIds) {
    socket.streamingSessionIds = new Set();
  }
  socket.streamingSessionIds.add(sessionId);
}

function removeStreamSubscriber(sessionId, socket) {
  if (!socket) return;
  if (sessionId) {
    const subs = activeStreamSubscribers.get(sessionId);
    if (subs) {
      subs.delete(socket);
      if (subs.size === 0) {
        activeStreamSubscribers.delete(sessionId);
        activeSubscribedSessions.delete(sessionId);
      }
    }
    if (socket.streamingSessionIds) {
      socket.streamingSessionIds.delete(sessionId);
    }
  } else if (socket.streamingSessionIds) {
    for (const sid of Array.from(socket.streamingSessionIds)) {
      const subs = activeStreamSubscribers.get(sid);
      if (subs) {
        subs.delete(socket);
        if (subs.size === 0) {
          activeStreamSubscribers.delete(sid);
          activeSubscribedSessions.delete(sid);
        }
      }
    }
    socket.streamingSessionIds.clear();
  }
}

let appVersion = '1.0.0';
try {
  const pkgPath = path.resolve(__dirname, '../package.json');
  if (fs.existsSync(pkgPath)) {
    const pkgData = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    if (pkgData.version) appVersion = pkgData.version;
  }
} catch (e) {}

let PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 8766;

// LAN pairing is outside the current release scope. Do not advertise interfaces.
function getLocalIps() {
  return [];
}

let lastNetworkIps = getLocalIps().join(',');
setInterval(() => {
  const localIps = getLocalIps();
  const key = localIps.join(',');
  if (key === lastNetworkIps) return;
  lastNetworkIps = key;
  broadcastPacket({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'NETWORK_INTERFACES',
    payload: { localIps },
  });
}, 5000);

function normalizeIp(ip) {
  if (!ip) return '';
  let s = String(ip).trim();
  if (s.startsWith('::ffff:')) s = s.slice(7);
  return s;
}

// Sanitize device name: strip ANSI escapes, HTML tags, control chars, cap to 48 chars
function sanitizeDeviceName(name) {
  if (typeof name !== 'string') return 'Soko Mobile Companion';
  let clean = name
    .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '') // strip script blocks and content
    .replace(/<style\b[^<]*(?:(?!<\/style>)<[^<]*)*<\/style>/gi, '')   // strip style blocks and content
    .replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '') // strip ANSI escape sequences
    .replace(/<[^>]*>/g, '') // strip HTML tags
    .replace(/[\x00-\x1F\x7F-\x9F]/g, '') // strip control chars
    .trim();
  if (clean.length > 48) {
    clean = clean.slice(0, 48).trim();
  }
  return clean || 'Soko Mobile Companion';
}

function scanAvailableDevices() {
  const devices = [];
  const now = Date.now();
  const MAX_SOCKET_AGE_MS = 5 * 60 * 1000; // 5 minutes freshness window

  // Query ONLY active WebSocket clients from activeClients that have announced themselves as Soko Mobile
  for (const socket of activeClients) {
    if (!socket || socket.isSokoMobile !== true || socket.isLocalDesktop) {
      continue;
    }

    // Check socket freshness and readyState === WebSocket.OPEN
    if (socket.destroyed || socket.closed) {
      continue;
    }

    const isOpen =
      (typeof WebSocket !== 'undefined' && socket.readyState === WebSocket.OPEN) ||
      socket.readyState === 1 ||
      socket.readyState === 'open';
    if (!isOpen) {
      continue;
    }

    if (socket.isFresh === false) {
      continue;
    }

    const lastActivity = socket.lastSeen || socket.announcedAt || socket.connectedAt || now;
    if (now - lastActivity > MAX_SOCKET_AGE_MS) {
      continue;
    }

    const cleanIp = socket.simulatedRemoteIp || normalizeIp(socket.remoteAddress) || '127.0.0.1';
    const devId = socket.deviceId || `wifi-companion-${cleanIp}`;
    const devName = sanitizeDeviceName(socket.deviceName || 'Mobile Companion');
    const devModel = socket.deviceModel || 'Soko Mobile Companion';

    devices.push({
      id: devId,
      deviceId: devId,
      name: devName,
      model: devModel,
      cleanIp: cleanIp,
      ipAddress: cleanIp,
      transport: 'wifi',
      rssi: typeof socket.rssi === 'number' ? socket.rssi : -45,
      isSokoMobile: true,
      isPaired: Boolean(socket.isAuthorized),
      isAuthorized: Boolean(socket.isAuthorized),
      requiresPairing: !socket.isAuthorized,
    });
  }

  return devices;
}

// ------------------------------------------------------------------------------
// Native AI Token Engine: Industry-standard telemetry with Protobuf SQLite decoder,
// precise turn-delta slicing, fork deduplication, and cache hit metrics
// ------------------------------------------------------------------------------
let DatabaseSyncClass = null;
try {
  DatabaseSyncClass = require('node:sqlite').DatabaseSync;
} catch (e) {}

let tokenCache = null;
let tokenCacheTime = 0;
const TOKEN_CACHE_TTL_MS = 10000;

// High-speed in-memory caches to prevent repeated file reading for unchanged sessions
const agySessionCache = new Map();
const codexSessionCache = new Map();

function decodeAntigravityVarint(buf, offset) {
  let res = 0;
  for (let count = 0; count < 10; count++) {
    if (offset >= buf.length) return [null, offset];
    const b = buf[offset++];
    res += (b & 0x7f) * 2 ** (count * 7);
    if (!(b & 0x80)) return [res, offset];
  }
  return [null, offset];
}

function findAntigravityProtoFields(buf) {
  const fields = [];
  let offset = 0;
  while (offset < buf.length) {
    const [tag, next] = decodeAntigravityVarint(buf, offset);
    if (tag === null) break;
    offset = next;
    const fieldNum = Math.floor(tag / 8);
    const wireType = tag & 7;
    if (wireType === 0) {
      const [val, vNext] = decodeAntigravityVarint(buf, offset);
      offset = vNext;
      fields.push({ num: fieldNum, val });
    } else if (wireType === 2) {
      const [len, lNext] = decodeAntigravityVarint(buf, offset);
      offset = lNext;
      if (len > buf.length - offset) break;
      fields.push({ num: fieldNum, val: buf.subarray(offset, offset + len) });
      offset += len;
    } else if (wireType === 1) {
      offset += 8;
    } else if (wireType === 5) {
      offset += 4;
    } else {
      break;
    }
  }
  return fields;
}

function extractAntigravityGenInfo(buf) {
  try {
    const root = findAntigravityProtoFields(buf);
    const f1 = root.find((f) => f.num === 1)?.val;
    if (!f1) return null;
    const inner = findAntigravityProtoFields(f1);

    let model = null;
    const f19 = inner.find((f) => f.num === 19)?.val;
    if (f19) model = Buffer.from(f19).toString('utf8').trim();

    let lastStepIndex = null;
    for (const f of inner) {
      if (f.num !== 20 || !f.val) continue;
      const kv = findAntigravityProtoFields(f.val);
      const k = kv.find((x) => x.num === 1)?.val;
      const v = kv.find((x) => x.num === 2)?.val;
      if (k && Buffer.from(k).toString('utf8') === 'last_step_index' && v) {
        const rawStep = Buffer.from(v).toString('utf8').trim();
        if (/^\d+$/.test(rawStep)) lastStepIndex = Number(rawStep);
      }
    }

    const f4 = inner.find((f) => f.num === 4)?.val;
    if (f4) {
      const f4fields = findAntigravityProtoFields(f4);
      const sTok = f4fields.find((f) => f.num === 1)?.val || 0;
      const pTok = f4fields.find((f) => f.num === 2)?.val || 0;
      const cTok = f4fields.find((f) => f.num === 5)?.val || 0;
      const oTok = f4fields.find((f) => f.num === 3)?.val || 0;
      const tTok = f4fields.find((f) => f.num === 9)?.val || 0;
      const rTok = f4fields.find((f) => f.num === 10)?.val || 0;

      return {
        model,
        lastStepIndex,
        sysTokens: sTok,
        promptTokens: pTok,
        uncachedInput: sTok + pTok,
        cachedInput: cTok,
        outputTokens: oTok,
        textOutput: tTok,
        reasoningOutput: rTok,
        totalTokens: sTok + pTok + cTok + oTok,
      };
    }
  } catch (e) {}
  return null;
}

function readSqliteMetadata(dbPath) {
  try {
    if (!fs.existsSync(dbPath)) return null;
    let rows = null;
    if (DatabaseSyncClass) {
      try {
        const db = new DatabaseSyncClass(dbPath, { readOnly: true });
        rows = db.prepare('SELECT idx, quote(data) as hex FROM gen_metadata ORDER BY idx').all();
        db.close();
      } catch (e) {}
    }
    if (!rows) {
      const stdout = execSync(
        `sqlite3 -readonly -json "${dbPath}" "SELECT idx, quote(data) as hex FROM gen_metadata ORDER BY idx"`,
        { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 5000 }
      );
      rows = JSON.parse(stdout);
    }
    if (!Array.isArray(rows) || rows.length === 0) return null;
    const map = new Map();
    for (const r of rows) {
      if (!r.hex || !r.hex.startsWith("X'")) continue;
      const buf = Buffer.from(r.hex.slice(2, -1), 'hex');
      const info = extractAntigravityGenInfo(buf);
      if (info && info.lastStepIndex !== null) {
        map.set(info.lastStepIndex + 1, info);
      }
    }
    return map;
  } catch (e) {
    return null;
  }
}

function scanNativeTokenUsage() {
  const now = Date.now();
  if (tokenCache && (now - tokenCacheTime) < TOKEN_CACHE_TTL_MS) {
    return tokenCache;
  }

  const home = os.homedir();
  const startOfToday = new Date();
  startOfToday.setHours(0, 0, 0, 0);
  const todayTimestamp = startOfToday.getTime();

  const antigravity = {
    id: 'antigravity',
    name: 'Google Antigravity',
    totalTokens: 0,
    freshTokens: 0,
    inputTokens: 0,
    outputTokens: 0,
    cachedTokens: 0,
    todayTokens: 0,
    todayFreshTokens: 0,
    todayCachedTokens: 0,
    cacheHitRate: 0,
    sessionsCount: 0,
    color: '#4285F4',
  };

  const codex = {
    id: 'codex',
    name: 'OpenAI Codex CLI',
    totalTokens: 0,
    freshTokens: 0,
    inputTokens: 0,
    outputTokens: 0,
    cachedTokens: 0,
    todayTokens: 0,
    todayFreshTokens: 0,
    todayCachedTokens: 0,
    cacheHitRate: 0,
    sessionsCount: 0,
    color: '#10A37F',
  };

  const claude = {
    id: 'claude',
    name: 'Anthropic Claude',
    totalTokens: 0,
    freshTokens: 0,
    inputTokens: 0,
    outputTokens: 0,
    cachedTokens: 0,
    todayTokens: 0,
    todayFreshTokens: 0,
    todayCachedTokens: 0,
    cacheHitRate: 0,
    sessionsCount: 0,
    color: '#D97706',
  };

  const recentSessions = [];

  // 1. Scan Antigravity Brains (~/.gemini/antigravity-cli/brain, antigravity, antigravity-ide)
  const brainDirs = [
    path.join(home, '.gemini/antigravity-cli/brain'),
    path.join(home, '.gemini/antigravity/brain'),
    path.join(home, '.gemini/antigravity-ide/brain'),
  ];

  for (const bDir of brainDirs) {
    if (!fs.existsSync(bDir)) continue;
    try {
      const dirs = fs.readdirSync(bDir);
      for (const dir of dirs) {
        const transcriptPath = path.join(bDir, dir, '.system_generated/logs/transcript.jsonl');
        if (!fs.existsSync(transcriptPath)) continue;

        antigravity.sessionsCount++;
        try {
          const stat = fs.statSync(transcriptPath);
          const dbPath = path.join(path.dirname(bDir), 'conversations', `${dir}.db`);
          let dbStat = null;
          try {
            if (fs.existsSync(dbPath)) dbStat = fs.statSync(dbPath);
          } catch {}

          const cacheKey = transcriptPath;
          const cachedSession = agySessionCache.get(cacheKey);

          let sessionData;
          if (
            cachedSession &&
            cachedSession.mtimeMs === stat.mtimeMs &&
            cachedSession.size === stat.size &&
            (!dbStat || cachedSession.dbMtimeMs === dbStat.mtimeMs)
          ) {
            sessionData = cachedSession.data;
          } else {
            const dbMap = readSqliteMetadata(dbPath);
            const content = fs.readFileSync(transcriptPath, 'utf8');
            const lines = content.split('\n');

            let sessionPrompt = '';
            let sessionModel = 'Gemini';
            let sessionLastTime = stat.mtimeMs;
            const turns = [];

            for (const line of lines) {
              if (!line.trim()) continue;
              try {
                const item = JSON.parse(line);
                if (item.created_at) {
                  const t = new Date(item.created_at).getTime();
                  if (!isNaN(t)) sessionLastTime = t;
                }
                if (item.type === 'USER_INPUT' && item.content && !sessionPrompt) {
                  const clean = item.content.replace(/<[^>]+>/g, '').trim();
                  if (clean) sessionPrompt = clean.slice(0, 80);
                }

                if (item.type === 'PLANNER_RESPONSE') {
                  const stepIdx = item.step_index;
                  const ts = item.created_at ? new Date(item.created_at).getTime() : sessionLastTime;
                  let inp = 0;
                  let cache = 0;
                  let out = 0;

                  const dbTurn = dbMap?.get(stepIdx);
                  if (dbTurn) {
                    inp = dbTurn.uncachedInput || 0;
                    cache = dbTurn.cachedInput || 0;
                    out = dbTurn.outputTokens || 0;
                    if (dbTurn.model) sessionModel = dbTurn.model;
                  } else {
                    inp = item.input_tokens || 0;
                    cache = item.cache_read_tokens || 0;
                    out = item.output_tokens || 0;
                  }

                  const total = inp + cache + out;
                  if (total > 0) {
                    turns.push({ ts, inp, cache, out, total });
                  }
                }
              } catch {}
            }

            let sTotal = 0;
            let sInput = 0;
            let sCached = 0;
            let sOutput = 0;
            for (const t of turns) {
              sTotal += t.total;
              sInput += t.inp;
              sCached += t.cache;
              sOutput += t.out;
            }

            sessionData = {
              turns,
              totalTokens: sTotal,
              inputTokens: sInput,
              cachedTokens: sCached,
              outputTokens: sOutput,
              freshTokens: sInput + sOutput,
              timestamp: sessionLastTime,
              summary: sessionPrompt || `Session ${dir.slice(0, 8)}`,
              model: sessionModel,
            };

            agySessionCache.set(cacheKey, {
              mtimeMs: stat.mtimeMs,
              size: stat.size,
              dbMtimeMs: dbStat?.mtimeMs || 0,
              data: sessionData,
            });
          }

          antigravity.totalTokens += sessionData.totalTokens;
          antigravity.inputTokens += sessionData.inputTokens;
          antigravity.cachedTokens += sessionData.cachedTokens;
          antigravity.outputTokens += sessionData.outputTokens;
          antigravity.freshTokens += sessionData.freshTokens;

          for (const t of sessionData.turns) {
            if (t.ts >= todayTimestamp) {
              antigravity.todayTokens += t.total;
              antigravity.todayFreshTokens += (t.inp + t.out);
              antigravity.todayCachedTokens += t.cache;
            }
          }

          if (sessionData.totalTokens > 0) {
            recentSessions.push({
              id: `agy-${dir.slice(0, 8)}`,
              assistant: 'Antigravity',
              model: sessionData.model,
              tokens: sessionData.totalTokens,
              freshTokens: sessionData.freshTokens,
              cachedTokens: sessionData.cachedTokens,
              timestamp: sessionData.timestamp,
              summary: sessionData.summary,
            });
          }
        } catch {}
      }
    } catch {}
  }

  const agyTotalPrompt = antigravity.inputTokens + antigravity.cachedTokens;
  antigravity.cacheHitRate = agyTotalPrompt > 0 ? Math.round((antigravity.cachedTokens / agyTotalPrompt) * 100) : 0;

  // 2. Scan OpenAI Codex CLI Sessions (~/.codex/sessions) with incremental turn-delta slicing
  const codexDirs = process.env.SOKO_CODEX_SESSIONS_DIR
    ? process.env.SOKO_CODEX_SESSIONS_DIR.split(path.delimiter).filter(Boolean)
    : [process.env.CODEX_HOME ? path.join(process.env.CODEX_HOME, 'sessions') : path.join(home, '.codex/sessions')];
  function walkCodex(dir) {
    if (!fs.existsSync(dir)) return;
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walkCodex(full);
        } else if (entry.name.endsWith('.jsonl')) {
          codex.sessionsCount++;
          try {
            const stat = fs.statSync(full);
            const cachedSession = codexSessionCache.get(full);

            let sessionData;
            if (cachedSession && cachedSession.mtimeMs === stat.mtimeMs && cachedSession.size === stat.size) {
              sessionData = cachedSession.data;
            } else {
              const lines = fs.readFileSync(full, 'utf8').split('\n');
              let sessionTime = stat.mtimeMs;
              let prevUsage = { input: 0, cached: 0, output: 0, total: 0 };
              const turns = [];

              for (const line of lines) {
                if (!line.trim()) continue;
                try {
                  const obj = JSON.parse(line);
                  if (obj.timestamp) {
                    const t = new Date(obj.timestamp).getTime();
                    if (!isNaN(t)) sessionTime = t;
                  }

                  const isTokenCount = obj.type === 'token_count' || obj.payload?.type === 'token_count';
                  const isTokenRecord = obj.type === 'token_usage_record';
                  if (isTokenCount || isTokenRecord) {
                    const info = obj.payload?.info;
                    const tot = info?.total_token_usage
                      || obj.payload?.thread_token_usage
                      || (obj.type === 'token_count' ? obj.payload?.usage : null);
                    const last = info?.last_token_usage
                      || (isTokenRecord && !tot ? (obj.payload?.turn_token_usage || obj.payload?.usage) : null);
                    const ts = obj.timestamp ? new Date(obj.timestamp).getTime() : sessionTime;

                    let dInput = 0;
                    let dCached = 0;
                    let dOutput = 0;
                    let dTotal = 0;

                    if (tot) {
                      const totInput = tot.input_tokens || 0;
                      const totCached = tot.cached_input_tokens || 0;
                      const totOutput = (tot.output_tokens || 0) + (tot.reasoning_output_tokens || 0);
                      const totTotal = tot.total_tokens || (totInput + totOutput);

                      dInput = Math.max(0, totInput - prevUsage.input);
                      dCached = Math.max(0, totCached - prevUsage.cached);
                      dOutput = Math.max(0, totOutput - prevUsage.output);
                      dTotal = Math.max(0, totTotal - prevUsage.total);
                      prevUsage = {
                        input: Math.max(prevUsage.input, totInput),
                        cached: Math.max(prevUsage.cached, totCached),
                        output: Math.max(prevUsage.output, totOutput),
                        total: Math.max(prevUsage.total, totTotal),
                      };
                    } else if (last) {
                      dInput = last.input_tokens || 0;
                      dCached = last.cached_input_tokens || 0;
                      dOutput = (last.output_tokens || 0) + (last.reasoning_output_tokens || 0);
                      dTotal = last.total_tokens || (dInput + dOutput);
                    }

                    if (dTotal > 0 || dInput > 0 || dOutput > 0) {
                      const uncachedInput = Math.max(0, dInput - dCached);
                      turns.push({
                        ts,
                        inp: uncachedInput,
                        cache: dCached,
                        out: dOutput,
                        total: dTotal > 0 ? dTotal : (dInput + dOutput),
                      });
                    }
                  }
                } catch {}
              }

              let sTotal = 0;
              let sInput = 0;
              let sCached = 0;
              let sOutput = 0;
              for (const t of turns) {
                sTotal += t.total;
                sInput += t.inp;
                sCached += t.cache;
                sOutput += t.out;
              }

              sessionData = {
                turns,
                totalTokens: sTotal,
                inputTokens: sInput,
                cachedTokens: sCached,
                outputTokens: sOutput,
                freshTokens: sInput + sOutput,
                timestamp: sessionTime,
                summary: `Codex Session ${path.basename(full, '.jsonl').slice(-8)}`,
              };

              codexSessionCache.set(full, {
                mtimeMs: stat.mtimeMs,
                size: stat.size,
                data: sessionData,
              });
            }

            codex.totalTokens += sessionData.totalTokens;
            codex.inputTokens += sessionData.inputTokens;
            codex.cachedTokens += sessionData.cachedTokens;
            codex.outputTokens += sessionData.outputTokens;
            codex.freshTokens += sessionData.freshTokens;

            for (const t of sessionData.turns) {
              if (t.ts >= todayTimestamp) {
                codex.todayTokens += t.total;
                codex.todayFreshTokens += (t.inp + t.out);
                codex.todayCachedTokens += t.cache;
              }
            }

            if (sessionData.totalTokens > 0) {
              recentSessions.push({
                id: `codex-${path.basename(full, '.jsonl').slice(-8)}`,
                assistant: 'Codex',
                model: 'GPT-5.6 / Codex',
                tokens: sessionData.totalTokens,
                freshTokens: sessionData.freshTokens,
                cachedTokens: sessionData.cachedTokens,
                timestamp: sessionData.timestamp,
                summary: sessionData.summary,
              });
            }
          } catch {}
        }
      }
    } catch {}
  }
  for (const codexDir of codexDirs) {
    walkCodex(codexDir);
  }

  const codexTotalPrompt = codex.inputTokens + codex.cachedTokens;
  codex.cacheHitRate = codexTotalPrompt > 0 ? Math.round((codex.cachedTokens / codexTotalPrompt) * 100) : 0;

  // 3. Scan Anthropic Claude Sessions (~/.claude, ~/.config/claude)
  const claudePaths = [path.join(home, '.claude'), path.join(home, '.config/claude')];
  for (const cPath of claudePaths) {
    if (!fs.existsSync(cPath)) continue;
    try {
      const claudeEntries = fs.readdirSync(cPath, { withFileTypes: true });
      for (const entry of claudeEntries) {
        if (entry.name.endsWith('.json') || entry.name.endsWith('.jsonl')) {
          claude.sessionsCount++;
          try {
            const fpath = path.join(cPath, entry.name);
            const content = fs.readFileSync(fpath, 'utf8');
            const lines = content.split('\n');
            for (const line of lines) {
              if (!line.trim()) continue;
              const item = JSON.parse(line);
              const u = item.usage || item.token_usage;
              if (u) {
                const inp = u.input_tokens || 0;
                const cache = u.cache_read_input_tokens || u.cached_tokens || 0;
                const out = u.output_tokens || 0;
                const tot = u.total_tokens || (inp + cache + out);
                const ts = item.timestamp ? new Date(item.timestamp).getTime() : Date.now();

                claude.inputTokens += inp;
                claude.cachedTokens += cache;
                claude.outputTokens += out;
                claude.totalTokens += tot;
                claude.freshTokens += (inp + out);

                if (ts >= todayTimestamp) {
                  claude.todayTokens += tot;
                  claude.todayFreshTokens += (inp + out);
                  claude.todayCachedTokens += cache;
                }
              }
            }
          } catch {}
        }
      }
    } catch {}
  }
  const claudeTotalPrompt = claude.inputTokens + claude.cachedTokens;
  claude.cacheHitRate = claudeTotalPrompt > 0 ? Math.round((claude.cachedTokens / claudeTotalPrompt) * 100) : 0;

  // Sort recent sessions descending by timestamp
  recentSessions.sort((a, b) => b.timestamp - a.timestamp);

  const totalTokens = antigravity.totalTokens + codex.totalTokens + claude.totalTokens;
  const freshTokens = antigravity.freshTokens + codex.freshTokens + claude.freshTokens;
  const todayTokens = antigravity.todayTokens + codex.todayTokens + claude.todayTokens;
  const todayFreshTokens = antigravity.todayFreshTokens + codex.todayFreshTokens + claude.todayFreshTokens;
  const todayCachedTokens = antigravity.todayCachedTokens + codex.todayCachedTokens + claude.todayCachedTokens;
  const cachedTokens = antigravity.cachedTokens + codex.cachedTokens + claude.cachedTokens;
  const totalSessions = antigravity.sessionsCount + codex.sessionsCount + claude.sessionsCount;

  const grandTotalPrompt = (antigravity.inputTokens + codex.inputTokens + claude.inputTokens) + cachedTokens;
  const cacheHitRate = grandTotalPrompt > 0 ? Math.round((cachedTokens / grandTotalPrompt) * 100) : 0;

  tokenCache = {
    totalTokens,
    freshTokens,
    todayTokens,
    todayFreshTokens,
    todayCachedTokens,
    cachedTokens,
    cacheHitRate,
    totalSessions,
    byPlatform: {
      antigravity,
      codex,
      claude,
    },
    assistants: [antigravity, codex, claude],
    recentSessions: recentSessions.slice(0, 15),
    lastUpdated: now,
  };
  tokenCacheTime = now;
  return tokenCache;
}

let activeClients = new Set();
let pairedDevice = null;

// Path to mobile companion web application and transfer directory
const COMPANION_INDEX_CANDIDATES = [
  path.resolve(__dirname, '../apps/mobile/companion/index.html'),
  path.resolve(__dirname, '../../apps/mobile/companion/index.html'),
  path.resolve(__dirname, 'apps/mobile/companion/index.html'),
  path.resolve(__dirname, '../resources/apps/mobile/companion/index.html'),
  path.resolve(process.resourcesPath || '', 'apps/mobile/companion/index.html'),
  path.resolve(process.cwd(), 'apps/mobile/companion/index.html'),
];
const COMPANION_INDEX = COMPANION_INDEX_CANDIDATES.find((p) => fs.existsSync(p)) || COMPANION_INDEX_CANDIDATES[0];
function getSafeTransfersDir() {
  if (process.env.SOKO_TRANSFERS_DIR) return process.env.SOKO_TRANSFERS_DIR;

  // 1. Try local repo transfers directory if writable
  const repoCandidates = [
    path.resolve(process.cwd(), 'transfers'),
    path.resolve(__dirname, '../transfers'),
    path.resolve(__dirname, '../../transfers'),
  ];
  for (const cand of repoCandidates) {
    if (fs.existsSync(cand)) {
      try {
        fs.accessSync(cand, fs.constants.W_OK);
        return cand;
      } catch {}
    }
  }

  // 2. User-writable persistent directory in ~/.config/soko/transfers
  const userTransfers = path.resolve(os.homedir(), '.config/soko/transfers');
  try {
    fs.mkdirSync(userTransfers, { recursive: true });
    return userTransfers;
  } catch {}

  // 3. System temp fallback
  const tmpTransfers = path.resolve(os.tmpdir(), 'soko-transfers');
  try {
    fs.mkdirSync(tmpTransfers, { recursive: true });
  } catch {}
  return tmpTransfers;
}

const TRANSFERS_DIR = getSafeTransfersDir();

// ------------------------------------------------------------------------------
// Zero-Trust Security Engine & Threat Mitigations (docs/features/06-security-and-pairing.md)
// ------------------------------------------------------------------------------
const MAX_TIMESTAMP_DRIFT_MS = 60000; // ±60s clock drift window

// Step 08: Isolated replay guards (replaces process-wide highestSeenPacketId)
const encryptedReplayGuard = new ReplayGuard({
  maxDriftMs: MAX_TIMESTAMP_DRIFT_MS,
  maxEntries: 256,
  entryTtlMs: null,
});
const authenticatedPlainReplayGuard = new ReplayGuard({
  maxDriftMs: MAX_TIMESTAMP_DRIFT_MS,
  maxEntries: 256,
  entryTtlMs: null,
});
const ephemeralReplayGuard = new ReplayGuard({
  maxDriftMs: MAX_TIMESTAMP_DRIFT_MS,
  maxEntries: 128,
  entryTtlMs: 2 * MAX_TIMESTAMP_DRIFT_MS,
});
let nextReplaySocketId = 0;

function getSessionReplayScope(devRecord) {
  if (!devRecord || !devRecord.sessionKey) return null;
  const skHash = crypto.createHash('sha256').update(String(devRecord.sessionKey)).digest('hex').slice(0, 24);
  const epoch = Number.isSafeInteger(devRecord.replayEpoch) && devRecord.replayEpoch > 0 ? devRecord.replayEpoch : 1;
  return `${skHash}:e${epoch}`;
}

function resetDeviceReplayState(devRecord) {
  const scope = getSessionReplayScope(devRecord);
  if (!scope) return;
  encryptedReplayGuard.resetDevice(`enc:${scope}`);
  authenticatedPlainReplayGuard.resetDevice(`plain:${scope}`);
}

function clearAllReplayState() {
  encryptedReplayGuard.clear();
  authenticatedPlainReplayGuard.clear();
}

function deauthorizeSocket(client) {
  if (!client || client.isLocalDesktop) return;
  try {
    if (typeof removeStreamSubscriber === 'function') removeStreamSubscriber(null, client);
  } catch {}
  client.isAuthorized = false;
  client.deviceId = null;
  client.token = null;
  client.envelopeCipher = null;
  client.cipherSessionKey = null;
  client.cipherEpoch = null;
}

function findValidTrustedDevice(presentedToken, presentedDeviceId) {
  if (!presentedToken || typeof presentedToken !== 'string') return null;
  let matchedDev = null;
  let matchedId = presentedDeviceId;
  if (presentedDeviceId && trustedDevices.has(presentedDeviceId)) {
    const candidate = trustedDevices.get(presentedDeviceId);
    if (candidate && typeof candidate.token === 'string' && safeEqualStrings(candidate.token, presentedToken)) {
      matchedDev = candidate;
    }
  }
  if (!matchedDev) {
    for (const [id, dev] of trustedDevices.entries()) {
      if (dev && typeof dev.token === 'string' && safeEqualStrings(dev.token, presentedToken)) {
        matchedDev = dev;
        matchedId = id;
      }
    }
  }
  if (!matchedDev) return null;
  const validation = tokenManager.validateToken(presentedToken);
  if (!validation.valid || validation.expired) return null;
  return { device: matchedDev, deviceId: matchedId };
}

function deleteTrustedDeviceAndAliases(deviceId) {
  const target = trustedDevices.get(deviceId);
  if (!target) return false;
  resetDeviceReplayState(target);
  const sk = target.sessionKey;
  trustedDevices.delete(deviceId);
  if (sk) {
    for (const [id, rec] of Array.from(trustedDevices.entries())) {
      if (rec && typeof rec.sessionKey === 'string' && safeEqualStrings(rec.sessionKey, sk)) {
        trustedDevices.delete(id);
      }
    }
  }
  return true;
}

function generateRandomPin() {
  const p1 = crypto.randomInt(100, 1000);
  const p2 = crypto.randomInt(100, 1000);
  return `${p1} ${p2}`;
}

let activeSasPin = generateRandomPin();
console.log(`[Security] Active SAS Pairing PIN initialized: ${activeSasPin}`);

// Persistent OS-standard Trust Store for authorized devices
const SOKO_CONFIG_DIR = resolveConfigDir();
const securityPaths = getSecurityPaths(SOKO_CONFIG_DIR);

const trustStore = new TrustStore({
  configDir: SOKO_CONFIG_DIR,
  legacyTransfersDir: TRANSFERS_DIR,
});
const trustedDevices = trustStore;

function saveTrustStore(store) {
  trustStore.save();
}

// Step 11/12 (S-04): Remote feature toggles (default OFF, fail-closed 0600 JSON), confirmations, and non-pairing limiters
let remoteFeatures = loadRemoteFeatures(SOKO_CONFIG_DIR);
const confirmationManager = createConfirmationManager({ ttlMs: 60_000, maxPending: 64 });
const authRefreshRateLimiter = new RateLimiter({ STAGE_1_ATTEMPTS: 5, STAGE_2_ATTEMPTS: 10, STAGE_3_ATTEMPTS: 20 });
const refreshBurstLimiter = new FixedWindowLimiter({ windowMs: 60_000, maxRequests: 10, maxEntries: 1024 });
const pairStatusLimiter = new FixedWindowLimiter({ windowMs: 60_000, maxRequests: 60, maxEntries: 1024 });
const remoteMutationLimiter = new FixedWindowLimiter({ windowMs: 60_000, maxRequests: 60, maxEntries: 1024 });
const MAX_AUDIO_STREAM_CLIENTS = 4;
// Map<deviceId, { pollTokenHash, ip, expiresAt, consumed }>
const pendingPollTokens = new Map();
const POLL_TOKEN_TTL_MS = 5 * 60 * 1000;

function issuePairPollToken(deviceId, remoteIp) {
  const now = Date.now();
  for (const [k, rec] of pendingPollTokens.entries()) {
    if (rec.expiresAt <= now) pendingPollTokens.delete(k);
  }
  if (pendingPollTokens.size >= 128) {
    const oldest = pendingPollTokens.keys().next().value;
    if (oldest !== undefined) pendingPollTokens.delete(oldest);
  }
  const pollToken = crypto.randomBytes(32).toString('hex');
  pendingPollTokens.set(deviceId, {
    pollToken,
    ip: normalizeIp(remoteIp),
    expiresAt: now + POLL_TOKEN_TTL_MS,
    consumed: false,
  });
  return pollToken;
}

function consumePairPollToken(deviceId, presentedPollToken, remoteIp) {
  if (!deviceId || typeof presentedPollToken !== 'string' || !presentedPollToken) return false;
  const rec = pendingPollTokens.get(deviceId);
  if (!rec) return false;
  if (rec.expiresAt <= Date.now()) {
    pendingPollTokens.delete(deviceId);
    return false;
  }
  if (rec.consumed) return false;
  if (!safeEqualStrings(rec.pollToken, presentedPollToken)) return false;
  if (rec.ip && normalizeIp(remoteIp) !== rec.ip) return false;
  rec.consumed = true;
  pendingPollTokens.delete(deviceId);
  return true;
}

function sendScopeDeniedHttp(res, scope) {
  res.writeHead(403, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ success: false, code: 'SCOPE_DENIED', error: `Missing required scope '${scope}'.` }));
}

function checkRemoteMutationRate(owner, req, res) {
  if (!owner || owner.isLoopback) return true;
  const key = owner.deviceKey || normalizeIp(req.socket.remoteAddress);
  const rc = remoteMutationLimiter.consume(key);
  if (!rc.allowed) {
    res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': String(rc.retryAfter) });
    res.end(JSON.stringify({ success: false, code: 'RATE_LIMITED', retryAfter: rc.retryAfter, error: 'Too many requests. Please slow down.' }));
    return false;
  }
  return true;
}

function getPublicRemoteFeaturesSummary() {
  return {
    remoteCliEnabled: remoteFeatures.remoteCliEnabled === true,
    remoteAgentDispatchEnabled: remoteFeatures.remoteAgentDispatchEnabled === true,
    approvedWorkspaceCount: Array.isArray(remoteFeatures.approvedWorkspaces) ? remoteFeatures.approvedWorkspaces.length : 0,
  };
}

function isRemoteScopeAllowed(owner, scope) {
  if (!owner) return false;
  if (owner.isLoopback) return true;
  if (!owner.deviceId) return false;
  return trustStore.hasScope(owner.deviceId, scope);
}

function getDeviceAliasIds(deviceId) {
  const ids = new Set();
  if (!deviceId) return ids;
  ids.add(deviceId);
  const rec = trustedDevices.get(deviceId);
  if (rec && rec.sessionKey) {
    for (const [id, entry] of trustedDevices.entries()) {
      if (entry && typeof entry.sessionKey === 'string' && safeEqualStrings(entry.sessionKey, rec.sessionKey)) {
        ids.add(id);
      }
    }
  }
  return ids;
}

function closeRevokedSocket(client, code = 4001, reason = 'SESSION_REVOKED') {
  if (!client || client.isLocalDesktop) return;
  deauthorizeSocket(client);
  try {
    if (typeof client.close === 'function' && (client.readyState === WebSocket.OPEN || client.readyState === WebSocket.CONNECTING)) {
      client.close(code, reason);
    }
  } catch {}
}

function readJsonBody(req, res, maxBytes, onOk) {
  const chunks = [];
  let totalBytes = 0;
  let aborted = false;
  req.on('data', (chunk) => {
    if (aborted) return;
    totalBytes += chunk.length;
    if (totalBytes > maxBytes) {
      aborted = true;
      res.writeHead(413, { 'Content-Type': 'application/json', Connection: 'close' });
      res.end(JSON.stringify({ success: false, code: 'PAYLOAD_TOO_LARGE', error: `Request body exceeds ${maxBytes} bytes.` }), () => {
        try { req.destroy(); } catch {}
      });
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => {
    if (aborted) return;
    const raw = Buffer.concat(chunks).toString('utf8');
    let parsed = {};
    if (raw.trim().length > 0) {
      try {
        parsed = JSON.parse(raw);
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, code: 'INVALID_JSON', error: 'Invalid JSON request body.' }));
        return;
      }
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'INVALID_JSON', error: 'JSON body must be an object.' }));
      return;
    }
    onOk(parsed);
  });
}

function revokeDeviceSockets(deviceIds, payload = {}, closeCode = 4001, closeReason = 'DEVICE_UNPAIRED') {
  const idSet = deviceIds instanceof Set ? deviceIds : new Set(Array.isArray(deviceIds) ? deviceIds : [deviceIds].filter(Boolean));
  for (const client of Array.from(activeClients)) {
    if (!client.isLocalDesktop && client.deviceId && idSet.has(client.deviceId)) {
      const targetId = client.deviceId;
      sendWsPacket(client, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'DEVICE_UNPAIRED',
        payload: {
          success: true,
          deviceId: targetId,
          ...payload,
        },
      });
      closeRevokedSocket(client, closeCode, closeReason);
    }
  }
}

function revokeAllDeviceSockets(payload = {}, closeCode = 4001, closeReason = 'ALL_SESSIONS_REVOKED') {
  for (const client of Array.from(activeClients)) {
    if (!client.isLocalDesktop) {
      sendWsPacket(client, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'DEVICE_UNPAIRED',
        payload: {
          success: true,
          ...payload,
        },
      });
      closeRevokedSocket(client, closeCode, closeReason);
    }
  }
}

const tokenManager = new TokenManager(trustStore, { tokenTtlMs: DEFAULT_TOKEN_TTL_MS });
const rateLimiter = new RateLimiter();
const corsHardener = new CorsHardener({
  port: PORT,
  getLocalIps,
});
const tlsEngine = new TlsEngine({
  configDir: SOKO_CONFIG_DIR,
  getLocalIps,
});
const tlsInfo = tlsEngine.initialize();

rateLimiter.onAlert((alert) => {
  console.warn(`[Security Alert] ${alert.message}`);
  broadcastPacket({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'SECURITY_ALERT',
    payload: {
      type: 'RATE_LIMIT_ALERT',
      alertType: alert.alertType,
      ip: alert.ip,
      attempts: alert.attempts,
      retryAfter: alert.retryAfter,
      message: alert.message,
    },
  });
});
// Note: pairedDevice represents an actively connected and verified companion device.
// Stored devices in trustedDevices must connect and present their valid token before pairedDevice is set.
// A freshly installed app has no token and must pair via SAS PIN first.
pairedDevice = null;

function getDiscoveredUnpairedDevices() {
  return scanAvailableDevices().filter((d) => !d.isAuthorized);
}

const pendingPairRequests = new Map();

// ------------------------------------------------------------------------------
// REAL-TIME DESKTOP AUDIO STREAMING ENGINE & PIPEWIRE MONITORING
// ------------------------------------------------------------------------------
const activeAudioStreamsMp3 = new Set();
const activeAudioStreamsOpus = new Set();
const activeAudioStreams = activeAudioStreamsMp3; // Compatibility alias
const activeMusicStreams = new Set();
let audioFfmpegProc = null;
let audioFfmpegProcMp3 = null;
let audioFfmpegProcOpus = null;
let audioDeviceWatcherProc = null;
let currentMonitorSource = null;
let deviceSwitchDebounceTimer = null;
const linuxPlayer = os.platform() === 'linux'
  ? require('../packages/media/linux-player').createLinuxPlayer({
      onChange() {
        // A late PipeWire sample must never revive a player that just disappeared.
        fallbackGeneration++;
        fallbackStream = null;
        broadcastAudioStatus();
      },
    })
  : null;
let fallbackStream = null;
let fallbackGeneration = 0;
let lastPlayback = '';
let latestMusicNowPlaying = null;
let lastGitActivity = null;
let lastGitActivityBroadcastAt = 0;

function broadcastGitActivity(action) {
  if (!action) return;
  const now = Date.now();
  if (lastGitActivity && lastGitActivity.action === action && now - lastGitActivityBroadcastAt < 1500) {
    return;
  }
  lastGitActivity = { action, timestamp: now };
  lastGitActivityBroadcastAt = now;
  console.log(`[Bridge Git] Emitting git ${action} activity event`);
  broadcastPacket({
    magic: 'SK',
    version: 1,
    packetId: now,
    timestamp: now,
    packetType: 'GIT_ACTIVITY_EVENT',
    payload: lastGitActivity,
  });
}

function getAudioSourceDescription() {
  if (os.platform() === 'win32') {
    return 'Desktop WASAPI Loopback';
  } else if (os.platform() === 'darwin') {
    return 'Desktop CoreAudio';
  }
  return 'Desktop PipeWire / PulseAudio';
}

function getDefaultMonitorSource() {
  if (os.platform() === 'win32') {
    return 'default';
  }
  try {
    const wpctlOut = execSync('wpctl status', { encoding: 'utf8', timeout: 1000 });
    const sinkMatch = wpctlOut.match(/Sinks:[\s\S]*?\*\s+(\d+)\./);
    if (sinkMatch && sinkMatch[1]) {
      const sinkId = sinkMatch[1];
      const inspectOut = execSync(`wpctl inspect ${sinkId}`, { encoding: 'utf8', timeout: 1000 });
      const nameMatch = inspectOut.match(/node\.name\s*=\s*"([^"]+)"/);
      if (nameMatch && nameMatch[1]) {
        return `${nameMatch[1]}.monitor`;
      }
    }
  } catch (err) {}

  try {
    const pactlOut = execSync('pactl get-default-sink', { encoding: 'utf8', timeout: 800 });
    const trimmed = pactlOut.trim();
    if (trimmed) return `${trimmed}.monitor`;
  } catch (err) {}

  return '@DEFAULT_MONITOR@';
}

let autoMuteSpeakerOnStream = false;
let previousSpeakerMuteState = null;

function getSpeakerMuteState() {
  if (os.platform() === 'linux') {
    try {
      const out = execSync('wpctl get-volume @DEFAULT_AUDIO_SINK@', { encoding: 'utf8', timeout: 600, stdio: ['ignore', 'pipe', 'ignore'] });
      return /MUTED/i.test(out);
    } catch {}
    try {
      const out = execSync('pactl get-sink-mute @DEFAULT_SINK@', { encoding: 'utf8', timeout: 600, stdio: ['ignore', 'pipe', 'ignore'] });
      return /yes/i.test(out);
    } catch {}
    try {
      const out = execSync('amixer get Master', { encoding: 'utf8', timeout: 600, stdio: ['ignore', 'pipe', 'ignore'] });
      return /\[off\]/i.test(out);
    } catch {}
  }
  return false;
}

function setSpeakerMute(mute) {
  if (os.platform() === 'linux') {
    try {
      const arg = mute ? '1' : '0';
      execSync(`wpctl set-mute @DEFAULT_AUDIO_SINK@ ${arg}`, { timeout: 600, stdio: ['ignore', 'ignore', 'ignore'] });
      console.log(`[Bridge Audio] Speaker mute set to ${mute} via wpctl`);
      return true;
    } catch {}
    try {
      const arg = mute ? '1' : '0';
      execSync(`pactl set-sink-mute @DEFAULT_SINK@ ${arg}`, { timeout: 600, stdio: ['ignore', 'ignore', 'ignore'] });
      return true;
    } catch {}
    try {
      const arg = mute ? 'mute' : 'unmute';
      execSync(`amixer set Master ${arg}`, { timeout: 600, stdio: ['ignore', 'ignore', 'ignore'] });
      return true;
    } catch {}
  } else if (os.platform() === 'darwin') {
    try {
      execSync(`osascript -e "set volume output muted ${mute ? 'true' : 'false'}"`, { timeout: 600, stdio: ['ignore', 'ignore', 'ignore'] });
      return true;
    } catch {}
  } else if (os.platform() === 'win32') {
    try {
      execSync('powershell -NoProfile -NonInteractive -Command "(New-Object -ComObject Wscript.Shell).SendKeys([char]0xAD)"', {
        timeout: 1000,
        stdio: ['ignore', 'ignore', 'ignore'],
      });
      console.log(`[Bridge Audio] Toggled Windows master volume mute via VK_VOLUME_MUTE`);
      return true;
    } catch {}
  }
  return false;
}

function toggleSpeakerMute() {
  const current = getSpeakerMuteState();
  const next = !current;
  setSpeakerMute(next);
  return next;
}

async function controlMediaPlayback(action, playerId, sender = null) {
  if (action === 'toggle') action = 'play-pause';
  if (action === 'prev') action = 'previous';
  if (!['play-pause', 'play', 'pause', 'next', 'previous', 'stop'].includes(action)) return false;
  if (playerId !== undefined && (typeof playerId !== 'string' || !playerId)) return false;

  const playback = currentPlayback();
  if (playerId !== undefined && playerId !== playback.playerId) return false;
  if (playback.playerId === 'connector') {
    broadcastPacket({
      magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
      packetType: 'AUDIO_CONTROL', payload: { action: action === 'previous' ? 'prev' : action },
    }, sender);
    return true;
  }

  const platform = os.platform();
  if (linuxPlayer) {
    if (!playback.playerId) return false;
    return linuxPlayer.control(action, playback.playerId);
  } else if (platform === 'darwin') {
    try {
      if (action === 'play-pause' || action === 'play' || action === 'pause') {
        execSync(`osascript -e 'tell application "System Events" to key code 16'`, { timeout: 1000, stdio: ['ignore', 'ignore', 'ignore'] });
      }
      return true;
    } catch {}
  } else if (platform === 'win32') {
    try {
      let vk = 0xB3; // VK_MEDIA_PLAY_PAUSE
      if (action === 'next') vk = 0xB0; // VK_MEDIA_NEXT_TRACK
      if (action === 'prev' || action === 'previous') vk = 0xB1; // VK_MEDIA_PREV_TRACK
      if (action === 'stop') vk = 0xB2; // VK_MEDIA_STOP
      const psCmd = `powershell -NoProfile -NonInteractive -Command "$wscript = New-Object -ComObject Wscript.Shell; $wscript.SendKeys([char]${vk})"`;
      execSync(psCmd, { timeout: 1500, stdio: ['ignore', 'ignore', 'ignore'] });
      return true;
    } catch {}
  }
  return false;
}

// Consider running streams from apps without a media session. Linked
// PipeWire ports and output devices can remain active long after a browser pauses.
const readAudioCommand = require('node:util').promisify(execFile);
async function runningStream() {
  const options = { encoding: 'utf8', timeout: 900, maxBuffer: 4 * 1024 * 1024 };
  const ignore = /speech-dispatcher|dummy/i;
  try {
    const { stdout } = await readAudioCommand('pw-dump', [], options);
    for (const node of JSON.parse(stdout)) {
      const props = node.info?.props;
      if (node.type !== 'PipeWire:Interface:Node' || node.info?.state !== 'running' ||
          props?.['media.class'] !== 'Stream/Output/Audio' || props['media.role'] === 'Notification') continue;
      const activeApp = props['application.name'] || props['node.name'] || 'Desktop audio';
      if (ignore.test(activeApp) || linuxPlayer.ownsStream(props)) continue;
      const title = String(props['media.title'] || props['media.name'] || '');
      return { activeApp, title: /playback/i.test(title) ? '' : title };
    }
    return null;
  } catch {}
  try {
    const { stdout } = await readAudioCommand('pactl', ['--format=json', 'list', 'sink-inputs'], options);
    for (const input of JSON.parse(stdout)) {
      const props = input.properties || {};
      const activeApp = props['application.name'] || 'Desktop audio';
      if (input.corked === false && !ignore.test(activeApp) && props['media.role'] !== 'event' && !linuxPlayer.ownsStream(props)) {
        return { activeApp, title: props['media.name'] || '' };
      }
    }
  } catch {}
  return null;
}

function publishMusicMetadata(track) {
  const now = Date.now();
  latestMusicNowPlaying = { ...track, updatedAt: now };
  broadcastPacket({
    magic: 'SK', version: 1, packetId: now, timestamp: now,
    packetType: 'MUSIC_NOW_PLAYING', payload: latestMusicNowPlaying,
  });
  // The Linux connector announces cache hits and completed downloads over
  // both transports. It cannot tell us whether the browser is still playing.
  if (!linuxPlayer) broadcastAudioStatus();
}

function currentPlayback() {
  const player = linuxPlayer?.current();
  // A different app's running stream can take over from a paused session.
  if (player && (player.isPlaying || !fallbackStream)) return player;

  // Preserve the existing connector fallback on platforms without MPRIS.
  const track = latestMusicNowPlaying;
  if (!linuxPlayer && track && (track.title || track.id)) {
    const age = Date.now() - track.updatedAt;
    const valid = activeMusicStreams.size > 0 || age < (Number(track.duration) || 300) * 1000 + 15000;
    if (valid && track.status !== 'stopped') {
      const isPlaying = track.status !== 'paused' && track.isPlaying !== false;
      return {
        playerId: 'connector', canPlay: true, isPlaying, playbackStatus: isPlaying ? 'playing' : 'paused',
        activeApp: track.artist || 'YouTube Music', title: track.title || 'Music Stream',
      };
    }
  }

  const isPlaying = os.platform() === 'win32'
    ? activeAudioStreamsMp3.size + activeAudioStreamsOpus.size + activeMusicStreams.size > 0
    : Boolean(fallbackStream);
  return {
    isPlaying, playbackStatus: isPlaying ? 'playing' : 'stopped',
    activeApp: fallbackStream?.activeApp || '', title: fallbackStream?.title || '',
    // A raw audio stream provides no transport controls.
    ...(linuxPlayer && { canPlay: false, canPause: false, canGoPrevious: false, canGoNext: false }),
  };
}

function audioStatus(playback = currentPlayback()) {
  const totalListeners = activeAudioStreamsMp3.size + activeAudioStreamsOpus.size + activeMusicStreams.size;
  const connectorPlaying = playback.playerId === 'connector' && playback.isPlaying;
  return {
    ...playback,
    isStreamingToMobile: totalListeners > 0 || connectorPlaying,
    activeListeners: totalListeners,
    activeListenersMp3: activeAudioStreamsMp3.size,
    activeListenersOpus: activeAudioStreamsOpus.size,
    supportedCodecs: ['opus', 'mp3'],
    defaultCodec: 'opus',
    bitrate: activeAudioStreamsOpus.size > 0 ? '96 kbps (Opus) / 192 kbps (MP3)' : '192 kbps',
    format: activeAudioStreamsOpus.size > 0 ? 'WebM Opus (48 kHz Stereo)' : 'MP3 (48 kHz Stereo)',
    source: connectorPlaying ? 'YouTube Music Connector' : getAudioSourceDescription(),
    monitorSource: currentMonitorSource || getDefaultMonitorSource(),
    isSpeakerMuted: getSpeakerMuteState(),
    autoMuteSpeakerOnStream,
  };
}

function broadcastAudioStatus() {
  const playback = currentPlayback();
  lastPlayback = JSON.stringify(playback);
  broadcastPacket({
    magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
    packetType: 'AUDIO_STATUS', payload: audioStatus(playback),
  });
}

let cachedFfmpegPath = null;
function resolveFfmpegPath() {
  if (cachedFfmpegPath) return cachedFfmpegPath;

  // 1. Explicit environment override
  if (process.env.SOKO_FFMPEG_PATH && fs.existsSync(process.env.SOKO_FFMPEG_PATH)) {
    console.log(`[Bridge Audio] Using explicit SOKO_FFMPEG_PATH: ${process.env.SOKO_FFMPEG_PATH}`);
    cachedFfmpegPath = process.env.SOKO_FFMPEG_PATH;
    return cachedFfmpegPath;
  }

  // 2. Check system ffmpeg on PATH
  try {
    const versionOut = execSync('ffmpeg -version', { timeout: 800, stdio: ['ignore', 'pipe', 'ignore'] }).toString();
    if (versionOut.includes('ffmpeg version')) {
      cachedFfmpegPath = 'ffmpeg';
      return cachedFfmpegPath;
    }
  } catch {}

  // 3. Bundled resources (Electron / Tauri packaged app resources)
  const candidateBundledPaths = [
    process.resourcesPath ? path.join(process.resourcesPath, 'ffmpeg') : null,
    process.resourcesPath ? path.join(process.resourcesPath, 'ffmpeg.exe') : null,
    process.resourcesPath ? path.join(process.resourcesPath, 'bin', 'ffmpeg') : null,
    process.resourcesPath ? path.join(process.resourcesPath, 'bin', 'ffmpeg.exe') : null,
    path.resolve(__dirname, '../bin/ffmpeg'),
    path.resolve(__dirname, '../bin/ffmpeg.exe'),
  ].filter(Boolean);

  for (const candidate of candidateBundledPaths) {
    if (fs.existsSync(candidate)) {
      console.log(`[Bridge Audio] Using bundled ffmpeg from: ${candidate}`);
      cachedFfmpegPath = candidate;
      return cachedFfmpegPath;
    }
  }

  // 4. Bundled ffmpeg-static npm package
  try {
    const staticPath = require('ffmpeg-static');
    if (staticPath && fs.existsSync(staticPath)) {
      console.log(`[Bridge Audio] Using npm ffmpeg-static at: ${staticPath}`);
      cachedFfmpegPath = staticPath;
      return cachedFfmpegPath;
    }
  } catch {}

  // 5. Fallback command
  cachedFfmpegPath = 'ffmpeg';
  return cachedFfmpegPath;
}

function getWindowsAudioInputArgs() {
  // 1. Probe DirectShow audio devices to find Stereo Mix or loopback
  try {
    const probeOut = execSync('ffmpeg -list_devices true -f dshow -i dummy 2>&1', {
      encoding: 'utf8',
      timeout: 1500,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const matches = [...probeOut.matchAll(/"([^"]+)"\s+\(audio\)/g)];
    if (matches.length > 0) {
      const loopbackMatch = matches.find((m) => /stereo\s*mix|loopback|what\s*u\s*hear|virtual/i.test(m[1]));
      const devName = loopbackMatch ? loopbackMatch[1] : matches[0][1];
      console.log(`[Bridge Audio] Windows DirectShow audio capture using: "${devName}"`);
      return ['-f', 'dshow', '-i', `audio=${devName}`];
    }
  } catch (err) {
    const errText = (err.stdout || '') + (err.stderr || '') + (err.message || '');
    const matches = [...errText.matchAll(/"([^"]+)"\s+\(audio\)/g)];
    if (matches.length > 0) {
      const loopbackMatch = matches.find((m) => /stereo\s*mix|loopback|what\s*u\s*hear|virtual/i.test(m[1]));
      const devName = loopbackMatch ? loopbackMatch[1] : matches[0][1];
      console.log(`[Bridge Audio] Windows DirectShow audio capture using: "${devName}"`);
      return ['-f', 'dshow', '-i', `audio=${devName}`];
    }
  }

  // 2. Fallback: try wasapi default if DirectShow device list is empty
  return ['-f', 'wasapi', '-i', 'default'];
}

function getPlatformAudioInputArgs(ffmpegBin, monitor) {
  const platform = os.platform();
  if (platform === 'win32') {
    return getWindowsAudioInputArgs();
  }
  if (platform === 'darwin') {
    return ['-f', 'avfoundation', '-i', ':0'];
  }
  // Linux PulseAudio / PipeWire capture
  const target = monitor || getDefaultMonitorSource();
  return ['-f', 'pulse', '-i', target];
}

function hotSwapAudioDevice(newSource) {
  if (!newSource || newSource === currentMonitorSource) return;
  console.log(`[Bridge Audio] Hot-swapping audio stream to newly active device: ${newSource} (was: ${currentMonitorSource})`);
  currentMonitorSource = newSource;

  // Hot swap MP3 broadcaster if active listeners exist (retains all client HTTP sockets)
  if (activeAudioStreamsMp3.size > 0) {
    if (audioFfmpegProcMp3) {
      try { audioFfmpegProcMp3.kill('SIGTERM'); } catch {}
      audioFfmpegProcMp3 = null;
    }
    startAudioBroadcasterMp3();
  }

  // Hot swap Opus broadcaster if active listeners exist (retains all client HTTP sockets)
  if (activeAudioStreamsOpus.size > 0) {
    if (audioFfmpegProcOpus) {
      try { audioFfmpegProcOpus.kill('SIGTERM'); } catch {}
      audioFfmpegProcOpus = null;
    }
    startAudioBroadcasterOpus();
  }

  broadcastAudioStatus();
}

function startAudioDeviceWatcher() {
  if (audioDeviceWatcherProc || os.platform() !== 'linux') return;

  const triggerCheck = () => {
    if (deviceSwitchDebounceTimer) clearTimeout(deviceSwitchDebounceTimer);
    deviceSwitchDebounceTimer = setTimeout(() => {
      try {
        const newSource = getDefaultMonitorSource();
        if (newSource && currentMonitorSource && newSource !== currentMonitorSource) {
          hotSwapAudioDevice(newSource);
        }
      } catch (err) {
        console.warn('[Bridge Audio] Error checking audio device change:', err.message);
      }
    }, 400);
  };

  try {
    const pactl = spawn('pactl', ['subscribe'], { stdio: ['ignore', 'pipe', 'ignore'] });
    pactl.stdout.on('data', (data) => {
      const text = data.toString();
      if (/sink|server/i.test(text)) {
        triggerCheck();
      }
    });
    pactl.on('error', () => {
      startPipewireDeviceWatcher(triggerCheck);
    });
    pactl.on('close', () => {
      audioDeviceWatcherProc = null;
    });
    audioDeviceWatcherProc = pactl;
  } catch (err) {
    startPipewireDeviceWatcher(triggerCheck);
  }
}

function startPipewireDeviceWatcher(triggerCheck) {
  try {
    const pwMon = spawn('pw-mon', ['-p', '-o', '-a'], { stdio: ['ignore', 'pipe', 'ignore'] });
    pwMon.stdout.on('data', () => {
      triggerCheck();
    });
    pwMon.on('error', () => {});
    pwMon.on('close', () => {
      audioDeviceWatcherProc = null;
    });
    audioDeviceWatcherProc = pwMon;
  } catch (err) {}
}

function startAudioBroadcasterMp3() {
  if (audioFfmpegProcMp3) return;
  const ffmpegBin = resolveFfmpegPath();
  const monitor = getDefaultMonitorSource();
  currentMonitorSource = monitor;
  startAudioDeviceWatcher();

  console.log(`[Bridge Audio] Starting MP3 audio capture from: ${monitor} (bin: ${ffmpegBin})`);
  const inputArgs = getPlatformAudioInputArgs(ffmpegBin, monitor);
  const ffmpegArgs = [
    '-fflags', 'nobuffer',
    '-flags', 'low_delay',
    ...inputArgs,
    '-ac', '2',
    '-ar', '48000',
    '-c:a', 'libmp3lame',
    '-b:a', '192k',
    '-write_xing', '0',
    '-id3v2_version', '0',
    '-f', 'mp3',
    '-',
  ];

  try {
    const env = {
      ...process.env,
      PIPEWIRE_LATENCY: '1024/48000',
    };
    audioFfmpegProcMp3 = spawn(ffmpegBin, ffmpegArgs, {
      stdio: ['ignore', 'pipe', 'ignore'],
      env,
    });
  } catch (err) {
    console.warn('[Bridge Audio] Failed to spawn ffmpeg MP3:', err.message);
    audioFfmpegProcMp3 = null;
    return;
  }

  audioFfmpegProc = audioFfmpegProcMp3; // Alias for backward compatibility

  audioFfmpegProcMp3.stdout.on('data', (chunk) => {
    for (const client of activeAudioStreamsMp3) {
      try {
        client.write(chunk);
      } catch (e) {
        activeAudioStreamsMp3.delete(client);
      }
    }
  });

  audioFfmpegProcMp3.on('close', () => {
    audioFfmpegProcMp3 = null;
    if (audioFfmpegProc === audioFfmpegProcMp3) audioFfmpegProc = null;
    broadcastAudioStatus();
  });

  audioFfmpegProcMp3.on('error', (err) => {
    console.warn('[Bridge Audio] ffmpeg MP3 error (ensure ffmpeg is installed):', err.message);
    audioFfmpegProcMp3 = null;
    if (audioFfmpegProc === audioFfmpegProcMp3) audioFfmpegProc = null;
    broadcastAudioStatus();
  });
}

function startAudioBroadcasterOpus() {
  if (audioFfmpegProcOpus) return;
  const ffmpegBin = resolveFfmpegPath();
  const monitor = getDefaultMonitorSource();
  currentMonitorSource = monitor;
  startAudioDeviceWatcher();

  console.log(`[Bridge Audio] Starting low-latency Opus WebM capture from: ${monitor} (bin: ${ffmpegBin})`);
  const inputArgs = getPlatformAudioInputArgs(ffmpegBin, monitor);
  const ffmpegArgs = [
    '-fflags', 'nobuffer',
    '-flags', 'low_delay',
    ...inputArgs,
    '-ac', '2',
    '-ar', '48000',
    '-c:a', 'libopus',
    '-b:a', '96k',
    '-vbr', 'on',
    '-compression_level', '10',
    '-application', 'audio',
    '-frame_duration', '20',
    '-content_type', 'audio/webm',
    '-f', 'webm',
    '-',
  ];

  try {
    const env = {
      ...process.env,
      PIPEWIRE_LATENCY: '512/48000',
    };
    audioFfmpegProcOpus = spawn(ffmpegBin, ffmpegArgs, {
      stdio: ['ignore', 'pipe', 'ignore'],
      env,
    });
  } catch (err) {
    console.warn('[Bridge Audio] Failed to spawn ffmpeg Opus:', err.message);
    audioFfmpegProcOpus = null;
    return;
  }

  audioFfmpegProcOpus.stdout.on('data', (chunk) => {
    for (const client of activeAudioStreamsOpus) {
      try {
        client.write(chunk);
      } catch (e) {
        activeAudioStreamsOpus.delete(client);
      }
    }
  });

  audioFfmpegProcOpus.on('close', () => {
    audioFfmpegProcOpus = null;
    broadcastAudioStatus();
  });

  audioFfmpegProcOpus.on('error', (err) => {
    console.warn('[Bridge Audio] ffmpeg Opus error:', err.message);
    audioFfmpegProcOpus = null;
    broadcastAudioStatus();
  });
}

function startAudioBroadcaster(preferredCodec = 'mp3') {
  if (preferredCodec === 'opus') {
    startAudioBroadcasterOpus();
  } else {
    startAudioBroadcasterMp3();
  }
}

function stopAudioBroadcasterIfNoClients() {
  if (activeAudioStreamsMp3.size === 0 && audioFfmpegProcMp3) {
    console.log('[Bridge Audio] No active MP3 listeners. Stopping MP3 capture.');
    const proc = audioFfmpegProcMp3;
    audioFfmpegProcMp3 = null;
    try {
      proc.kill('SIGTERM');
      setTimeout(() => {
        try {
          if (!proc.killed) proc.kill('SIGKILL');
        } catch {}
      }, 500);
    } catch {}
  }

  if (activeAudioStreamsOpus.size === 0 && audioFfmpegProcOpus) {
    console.log('[Bridge Audio] No active Opus listeners. Stopping Opus capture.');
    const proc = audioFfmpegProcOpus;
    audioFfmpegProcOpus = null;
    try {
      proc.kill('SIGTERM');
      setTimeout(() => {
        try {
          if (!proc.killed) proc.kill('SIGKILL');
        } catch {}
      }, 500);
    } catch {}
  }

  if (activeAudioStreamsMp3.size === 0 && activeAudioStreamsOpus.size === 0) {
    audioFfmpegProc = null;
    if (audioDeviceWatcherProc) {
      try {
        audioDeviceWatcherProc.kill('SIGTERM');
      } catch {}
      audioDeviceWatcherProc = null;
    }
  }
}

// Session updates arrive via D-Bus. Poll only for raw streams and connector expiry.
async function pollAudio() {
  if (linuxPlayer && !linuxPlayer.current()?.isPlaying) {
    const generation = ++fallbackGeneration;
    const stream = await runningStream();
    if (generation !== fallbackGeneration) return;
    fallbackStream = stream;
  }
  if (JSON.stringify(currentPlayback()) !== lastPlayback) broadcastAudioStatus();
  // Hot-swap check: If default sink changes while streaming, adapt automatically
  if (activeAudioStreamsMp3.size > 0 || activeAudioStreamsOpus.size > 0) {
    try {
      const activeSource = getDefaultMonitorSource();
      if (activeSource && currentMonitorSource && activeSource !== currentMonitorSource) {
        hotSwapAudioDevice(activeSource);
      }
    } catch {}
  }
}

// ------------------------------------------------------------------------------
// Native CLI Agent Task Watcher (Google Antigravity, OpenAI Codex, Anthropic Claude)
// ------------------------------------------------------------------------------
let currentAgentActivity = {
  agent: null,
  name: null,
  status: 'idle',
  detail: '',
  message: '',
  tokensUsed: 0,
  timestamp: Date.now(),
};
let simulatedAgentActivity = null;
let simulationTimeout = null;
let lastAgentStateKey = '';

// Persistence cache for completed real agent tasks & multi-session registry
let realAgentCompletionCache = null;
let lastObservedWorkingAgent = null;
let focusedSessionId = null;
const AGENT_COMPLETION_RETENTION_MS = 20000; // 20s retention for completed agent tasks on HUD

// Multi-session registry: key -> session state
const agentSessionRegistry = new Map();
// Cache for parsed transcripts: path -> { mtimeMs, size, data }
const transcriptParseCache = new Map();
const codexActivityCache = new Map();

/**
 * Extracts clean user request from content.
 */
function extractUserGoal(content) {
  if (!content || typeof content !== 'string') return '';
  const match = content.match(/<USER_REQUEST>([\s\S]*?)<\/USER_REQUEST>/i);
  if (match) {
    const clean = match[1].trim();
    if (clean) return clean.slice(0, 80);
  }
  const stripped = content.replace(/<[^>]+>/g, '').trim();
  return stripped ? stripped.slice(0, 80) : '';
}

/**
 * Extracts a concrete, human-readable action description from a tool call.
 */
function formatToolCallAction(tc) {
  if (!tc) return '';
  const args = tc.args || {};
  let action = args.toolAction || args.toolSummary;
  if (typeof action === 'string') {
    action = action.replace(/^\"|\"$/g, '').trim();
    if (action) return action;
  }
  const name = tc.name || '';
  if (name === 'run_command') {
    let cmd = (args.CommandLine || args.command || '').replace(/^\"|\"$/g, '').trim();
    if (cmd) {
      if (/git\s+push/i.test(cmd)) {
        broadcastGitActivity('push');
      } else if (/git\s+commit/i.test(cmd)) {
        broadcastGitActivity('commit');
      }
      if (cmd.length > 50) cmd = cmd.slice(0, 47) + '...';
      return `$ ${cmd}`;
    }
    return 'Running command';
  }
  if (name === 'view_file' || name === 'read_file') {
    let file = (args.AbsolutePath || args.TargetFile || args.path || '').replace(/^\"|\"$/g, '').trim();
    if (file) return `Reading ${path.basename(file)}`;
    return 'Reading source file';
  }
  if (name === 'replace_file_content' || name === 'edit_file') {
    let file = (args.TargetFile || args.AbsolutePath || args.path || '').replace(/^\"|\"$/g, '').trim();
    const inst = (args.Instruction || args.Description || '').replace(/^\"|\"$/g, '').trim();
    if (inst) return inst.slice(0, 50);
    if (file) return `Editing ${path.basename(file)}`;
    return 'Modifying code file';
  }
  if (name === 'write_to_file') {
    let file = (args.TargetFile || args.AbsolutePath || '').replace(/^\"|\"$/g, '').trim();
    if (file) return `Writing ${path.basename(file)}`;
    return 'Creating new file';
  }
  if (name === 'search_web') {
    let q = (args.query || '').replace(/^\"|\"$/g, '').trim();
    return q ? `Searching: "${q.slice(0, 30)}"` : 'Searching web';
  }
  if (name === 'read_url_content') {
    let u = (args.Url || args.url || '').replace(/^\"|\"$/g, '').trim();
    try {
      const p = new URL(u);
      return `Fetching ${p.hostname}${p.pathname.slice(0, 20)}`;
    } catch {
      return 'Fetching webpage';
    }
  }
  if (name === 'ask_question') {
    return 'Clarifying requirements';
  }
  if (name === 'manage_task') {
    const act = (args.Action || '').replace(/^\"|\"$/g, '');
    return act ? `Task: ${act}` : 'Managing task';
  }
  return name ? `Executing ${name}` : 'Executing task';
}

function getDefaultWorkspace() {
  if (process.env.SOKO_WORKSPACE && fs.existsSync(process.env.SOKO_WORKSPACE)) {
    return process.env.SOKO_WORKSPACE;
  }
  const candidateFromScripts = path.resolve(__dirname, '..');
  if (fs.existsSync(path.join(candidateFromScripts, 'package.json'))) {
    return candidateFromScripts;
  }
  const candidateFromCwd = process.cwd();
  if (fs.existsSync(path.join(candidateFromCwd, 'package.json'))) {
    return candidateFromCwd;
  }
  return candidateFromScripts || candidateFromCwd;
}

const antigravityWorkspaceCache = new Map();

/**
 * Robustly resolves the workspace directory for an Antigravity agent session.
 * 1. Checks conversation_summaries.db in ~/.gemini/antigravity* directories.
 * 2. Checks conversations/<sessionId>.db trajectory metadata.
 * 3. Inspects parsed tool calls for file path arguments.
 * 4. Falls back to host project directory / Git repo root.
 */
function resolveAntigravityWorkspace(tPath, sessionId, parsedItems) {
  if (sessionId && antigravityWorkspaceCache.has(sessionId)) {
    return antigravityWorkspaceCache.get(sessionId);
  }

  let ws = '';

  try {
    const home = os.homedir();
    const candidateDirs = [
      path.resolve(tPath, '../../../../..'),
      path.join(home, '.gemini/antigravity-cli'),
      path.join(home, '.gemini/antigravity'),
      path.join(home, '.gemini/antigravity-ide'),
    ];

    for (const appDir of candidateDirs) {
      if (!fs.existsSync(appDir)) continue;

      // 1. Check conversation_summaries.db
      const dbPath = path.join(appDir, 'conversation_summaries.db');
      if (fs.existsSync(dbPath)) {
        try {
          const buf = fs.readFileSync(dbPath);
          const str = buf.toString('latin1');
          let pos = str.indexOf(sessionId);
          while (pos !== -1) {
            const chunk = str.slice(pos, pos + 1500);
            const match = chunk.match(/\["file:\/\/([^"\]]+)"\]/);
            if (match && match[1]) {
              ws = match[1];
              break;
            }
            pos = str.indexOf(sessionId, pos + 1);
          }
        } catch {}
      }
      if (ws) break;

      // 2. Check conversations/<sessionId>.db
      const sDbPath = path.join(appDir, 'conversations', `${sessionId}.db`);
      if (fs.existsSync(sDbPath)) {
        try {
          const buf = fs.readFileSync(sDbPath);
          const str = buf.toString('latin1');
          const match = str.match(/file:\/\/([a-zA-Z0-9_\-\/\.]+)/);
          if (match && match[1]) {
            let p = match[1];
            try {
              if (fs.existsSync(p) && fs.statSync(p).isFile()) p = path.dirname(p);
            } catch {}
            let cur = p;
            while (cur && cur !== '/' && cur !== path.dirname(cur)) {
              if (fs.existsSync(path.join(cur, '.git')) || fs.existsSync(path.join(cur, 'package.json'))) {
                ws = cur;
                break;
              }
              cur = path.dirname(cur);
            }
            if (!ws) ws = p;
            break;
          }
        } catch {}
      }
      if (ws) break;
    }
  } catch {}

  // 3. Inspect tool calls for absolute file paths
  if (!ws && parsedItems && Array.isArray(parsedItems)) {
    for (let i = parsedItems.length - 1; i >= 0; i--) {
      const item = parsedItems[i];
      if (item.tool_calls && Array.isArray(item.tool_calls)) {
        for (const tc of item.tool_calls) {
          const raw = tc.args?.Path || tc.args?.path || tc.args?.filePath || tc.args?.Cwd || tc.args?.cwd;
          if (raw && typeof raw === 'string') {
            const p = raw.replace(/^\"|\"$/g, '');
            if (p.startsWith('/') && !p.startsWith('/tmp') && !p.startsWith('/dev')) {
              let cur = fs.existsSync(p) && fs.statSync(p).isDirectory() ? p : path.dirname(p);
              while (cur && cur !== '/' && cur !== path.dirname(cur)) {
                if (fs.existsSync(path.join(cur, '.git')) || fs.existsSync(path.join(cur, 'package.json'))) {
                  ws = cur;
                  break;
                }
                cur = path.dirname(cur);
              }
              if (ws) break;
            }
          }
        }
      }
      if (ws) break;
    }
  }

  // 4. Default fallback: repo root / working directory
  if (!ws) {
    ws = getDefaultWorkspace();
  }

  if (ws && sessionId) {
    antigravityWorkspaceCache.set(sessionId, ws);
  }

  return ws;
}

/**
 * Parses an Antigravity session transcript into structured session state.
 */
function parseAntigravitySession(tPath, stat, now, passedSessionId) {
  const cached = transcriptParseCache.get(tPath);
  if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) {
    const ageMs = now - stat.mtimeMs;
    if (cached.data && !cached.data.isDone && ageMs > 8000 && !cached.data.isWaiting) {
      return {
        ...cached.data,
        isDone: true,
        detail: cached.data.taskSummary ? `Finished: ${cached.data.taskSummary}` : 'Task completed successfully',
      };
    }
    return cached.data;
  }

  let detail = 'Working on task';
  let isDone = false;
  let isWaiting = false;
  let waitingDetail = '';
  let turnTokens = 0;
  let taskSummary = '';
  let workspace = '';
  let isSubagent = false;
  let parentSessionId = null;
  let parsed = [];

  try {
    const bufferSize = Math.min(stat.size, 262144);
    const buffer = Buffer.alloc(bufferSize);
    const fd = fs.openSync(tPath, 'r');
    fs.readSync(fd, buffer, 0, bufferSize, Math.max(0, stat.size - bufferSize));
    fs.closeSync(fd);

    // Extract head lines for subagent detection, parent session linkage, and workspace
    let headText = '';
    if (stat.size <= bufferSize) {
      headText = buffer.toString('utf8');
    } else {
      try {
        const headBuf = Buffer.alloc(Math.min(stat.size, 16384));
        const hFd = fs.openSync(tPath, 'r');
        fs.readSync(hFd, headBuf, 0, headBuf.length, 0);
        fs.closeSync(hFd);
        headText = headBuf.toString('utf8');
      } catch {}
    }

    const headLines = headText.trim().split('\n');
    for (let i = 0; i < Math.min(headLines.length, 5); i++) {
      if (!headLines[i].trim()) continue;
      try {
        const item = JSON.parse(headLines[i]);
        const src = item.source ? String(item.source) : '';
        const content = item.content ? String(item.content) : '';

        if (i === 0 || !isSubagent) {
          if (
            src.startsWith('SYSTEM') ||
            content.includes('sender=') ||
            content.includes('not actually sent by the user')
          ) {
            isSubagent = true;
          } else if (
            src === 'USER_EXPLICIT' ||
            content.includes('<USER_REQUEST>') ||
            item.type === 'USER_INPUT'
          ) {
            isSubagent = false;
          }
        }

        if (!parentSessionId) {
          if (item.parent_session_id || item.parentSessionId) {
            parentSessionId = item.parent_session_id || item.parentSessionId;
          } else if (content.includes('sender=')) {
            const sMatch = content.match(/sender=([a-zA-Z0-9_-]{8,})/i) ||
                          content.match(/parent[_-]?session[_-]?id[:=]\s*["']?([a-zA-Z0-9_-]{8,})/i);
            if (sMatch && sMatch[1]) {
              parentSessionId = sMatch[1];
            }
          }
        }
      } catch {}
    }

    const lines = buffer.toString('utf8').trim().split('\n');
    parsed = [];
    let lastUserIdx = -1;

    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].trim()) continue;
      try {
        const item = JSON.parse(lines[i]);
        parsed.push(item);
        if (item.type === 'USER_INPUT') {
          lastUserIdx = parsed.length - 1;
          const goal = extractUserGoal(item.content);
          if (goal) taskSummary = goal;
        }
        if (!workspace && item.tool_calls) {
          for (const tc of item.tool_calls) {
            const cwd = tc.args?.Cwd || tc.args?.cwd;
            if (cwd && typeof cwd === 'string') {
              workspace = cwd.replace(/^\"|\"$/g, '');
              break;
            }
          }
        }
      } catch {}
    }

    if (parsed.length > 0) {
      const startIdx = lastUserIdx >= 0 ? lastUserIdx : 0;
      for (let i = startIdx; i < parsed.length; i++) {
        turnTokens += (parsed[i].input_tokens || 0) + (parsed[i].output_tokens || 0);
      }

      const last = parsed[parsed.length - 1];
      isWaiting = false;
      waitingDetail = '';

      if (last.type !== 'GENERIC' && (!last.tool_calls || last.tool_calls.length === 0)) {
        const scanStart = lastUserIdx >= 0 ? lastUserIdx : 0;
        let unresolvedBgTaskId = null;
        let unresolvedSchedule = false;

        for (let i = scanStart; i < parsed.length; i++) {
          const item = parsed[i];
          const str = item.content ? String(item.content) : '';

          // Track launched background tasks
          const bgMatch = str.match(/background task with task id:\s*([^\s\n\r"']+)/i);
          if (bgMatch) {
            unresolvedBgTaskId = bgMatch[1].replace(/["']/g, '');
          }

          // Check if background task finished
          if (unresolvedBgTaskId && (str.includes(unresolvedBgTaskId) && /finish(ed)?|result:|completed/i.test(str))) {
            unresolvedBgTaskId = null;
          }

          // Track scheduled timers, subagent delegations, and swarm waits
          if (item.tool_calls && Array.isArray(item.tool_calls)) {
            for (const tc of item.tool_calls) {
              if (
                tc.name === 'schedule' ||
                tc.name === 'swarm_wait' ||
                tc.name === 'invoke_subagent' ||
                tc.name === 'swarm' ||
                tc.name === 'ask_question'
              ) {
                unresolvedSchedule = true;
              }
            }
          }
          if (
            unresolvedSchedule &&
            (item.type === 'SYSTEM_MESSAGE' ||
              str.includes('task-') ||
              /timer (fired|condition)|cron trigger|subagent finished|swarmed/i.test(str))
          ) {
            unresolvedSchedule = false;
          }
        }

        if (unresolvedBgTaskId || unresolvedSchedule) {
          isWaiting = true;
          waitingDetail = unresolvedBgTaskId
            ? (taskSummary ? `Running: ${taskSummary}` : `Background task (${unresolvedBgTaskId.slice(-8)})`)
            : 'Waiting for scheduled task';
        }
      }

      if (isWaiting) {
        detail = waitingDetail || (taskSummary ? `Running: ${taskSummary}` : 'Waiting for background task');
        isDone = false;
      } else if (last.tool_calls && last.tool_calls.length > 0) {
        const call = last.tool_calls[last.tool_calls.length - 1];
        detail = formatToolCallAction(call);
        isDone = false;
      } else if (last.type === 'GENERIC') {
        let prevToolAction = '';
        let lastToolName = '';
        for (let i = parsed.length - 2; i >= 0; i--) {
          const item = parsed[i];
          if (item.tool_calls && Array.isArray(item.tool_calls) && item.tool_calls.length > 0) {
            const call = item.tool_calls[item.tool_calls.length - 1];
            prevToolAction = formatToolCallAction(call);
            lastToolName = call.name || '';
            if (prevToolAction) break;
          }
        }
        if (last.content && typeof last.content === 'string' && /exit(ed)?\s+with\s+code\s+[1-9]/i.test(last.content)) {
          detail = prevToolAction ? `Failed: ${prevToolAction}` : 'Action failed';
        } else if (prevToolAction) {
          detail = prevToolAction;
        } else {
          detail = taskSummary ? `Working on: ${taskSummary}` : 'Reasoning next step';
        }

        // If the last executed action was send_message (completion report sent to parent/user)
        // or if file write has stopped (> 8s quiet without active tool execution):
        const ageMs = now - stat.mtimeMs;
        if (lastToolName === 'send_message' || ageMs > 8000) {
          isDone = true;
          detail = taskSummary ? `Finished: ${taskSummary}` : 'Task completed successfully';
        } else {
          isDone = false;
        }
      } else if (last.type === 'PLANNER_RESPONSE' || last.type === 'MODEL' || last.type === 'ASSISTANT') {
        isDone = true;
        let summary = '';
        if (last.content && typeof last.content === 'string') {
          const lines = last.content.split('\n');
          for (const rawLine of lines) {
            const clean = rawLine.replace(/^[#*`>\s-]+/, '').replace(/^\[!.*?\]/, '').trim();
            if (clean && clean.length > 5 && !clean.toLowerCase().startsWith('task id')) {
              summary = clean.slice(0, 80);
              break;
            }
          }
        }
        if (summary) {
          taskSummary = summary;
        }
        detail = taskSummary ? `Finished: ${taskSummary}` : 'Task completed successfully';
      } else if (last.type === 'USER_INPUT') {
        detail = taskSummary ? `Reviewing: ${taskSummary}` : 'Reviewing prompt';
        isDone = false;
      }
    }
  } catch {}

  // If taskSummary or workspace is missing, inspect head of file
  if (!taskSummary || !workspace) {
    try {
      const headSize = Math.min(stat.size, 16384);
      const headBuf = Buffer.alloc(headSize);
      const fd = fs.openSync(tPath, 'r');
      fs.readSync(fd, headBuf, 0, headSize, 0);
      fs.closeSync(fd);
      const headLines = headBuf.toString('utf8').trim().split('\n');
      for (const hLine of headLines) {
        if (!hLine.trim()) continue;
        try {
          const item = JSON.parse(hLine);
          if (!taskSummary && item.type === 'USER_INPUT' && item.content) {
            const goal = extractUserGoal(item.content);
            if (goal) taskSummary = goal;
          }
          if (!workspace) {
            if (item.content && typeof item.content === 'string') {
              const wsMatch = item.content.match(/Active Workspaces:\s*\n\s*-\s*([^\n\r]+)/i) ||
                              item.content.match(/Command Working Directory:\s*([^\n\r]+)/i);
              if (wsMatch) workspace = wsMatch[1].trim();
            }
            if (!workspace && item.tool_calls) {
              for (const tc of item.tool_calls) {
                const cwd = tc.args?.Cwd || tc.args?.cwd;
                if (cwd && typeof cwd === 'string') {
                  workspace = cwd.replace(/^\"|\"$/g, '');
                  break;
                }
              }
            }
          }
        } catch {}
      }
    } catch {}
  }

  if (!workspace) {
    const sId = passedSessionId || path.basename(path.resolve(tPath, '../../..'));
    workspace = resolveAntigravityWorkspace(tPath, sId, parsed);
  }

  const workspaceName = workspace ? path.basename(workspace) : '';
  const sessionData = {
    detail,
    isDone,
    isWaiting,
    turnTokens,
    taskSummary,
    workspace,
    workspaceName,
    isSubagent: Boolean(isSubagent),
    parentSessionId: parentSessionId || null,
    mtimeMs: stat.mtimeMs,
  };

  transcriptParseCache.set(tPath, {
    mtimeMs: stat.mtimeMs,
    size: stat.size,
    data: sessionData,
  });

  return sessionData;
}

function simulateAgent(agentId, detail, durationMs = 6000) {
  if (simulationTimeout) {
    clearTimeout(simulationTimeout);
    simulationTimeout = null;
  }
  if (!agentId || agentId === 'none' || agentId === 'reset') {
    simulatedAgentActivity = null;
    broadcastAgentActivity();
    return;
  }

  const names = {
    antigravity: 'Google Antigravity',
    codex: 'OpenAI Codex',
    claude: 'Anthropic Claude',
  };
  const defaultDetails = {
    antigravity: 'Analyzing codebase & executing tools',
    codex: 'Streaming code generation',
    claude: 'Reasoning and synthesizing context',
  };

  const simulatedTokens = {
    antigravity: 1840,
    codex: 1250,
    claude: 2130,
  };
  const tokenCount = simulatedTokens[agentId] || 1500;

  simulatedAgentActivity = {
    agent: agentId,
    activeAgent: agentId,
    name: names[agentId] || agentId,
    status: 'working',
    detail: detail || defaultDetails[agentId] || 'Agent task in progress',
    message: detail || 'Agent task in progress',
    taskSummary: detail || 'Agent task in progress',
    tokensUsed: tokenCount,
    workspace: '/home/saurabh/coding/soko',
    workspaceName: 'soko',
    isSubagent: false,
    parentSessionId: null,
    activeCount: 1,
    activeSessions: [{
      sessionId: 'simulated-' + agentId,
      agent: agentId,
      name: names[agentId] || agentId,
      status: 'working',
      detail: detail || defaultDetails[agentId] || 'Agent task in progress',
      message: detail || 'Agent task in progress',
      taskSummary: detail || 'Agent task in progress',
      tokensUsed: tokenCount,
      workspace: '/home/saurabh/coding/soko',
      workspaceName: 'soko',
      isSubagent: false,
      parentSessionId: null,
      timestamp: Date.now(),
    }],
    timestamp: Date.now(),
  };
  broadcastAgentActivity();

  simulationTimeout = setTimeout(() => {
    // Show completed status with message and tokens used
    simulatedAgentActivity = {
      agent: agentId,
      activeAgent: agentId,
      name: names[agentId] || agentId,
      status: 'completed',
      detail: 'Task completed',
      message: detail ? `Finished: ${detail}` : 'Task completed successfully',
      taskSummary: detail ? `Finished: ${detail}` : 'Task completed successfully',
      tokensUsed: tokenCount,
      workspace: '/home/saurabh/coding/soko',
      workspaceName: 'soko',
      isSubagent: false,
      parentSessionId: null,
      activeCount: 0,
      activeSessions: [{
        sessionId: 'simulated-' + agentId,
        agent: agentId,
        name: names[agentId] || agentId,
        status: 'completed',
        detail: 'Task completed',
        message: detail ? `Finished: ${detail}` : 'Task completed successfully',
        taskSummary: detail ? `Finished: ${detail}` : 'Task completed successfully',
        tokensUsed: tokenCount,
        workspace: '/home/saurabh/coding/soko',
        workspaceName: 'soko',
        isSubagent: false,
        parentSessionId: null,
        timestamp: Date.now(),
      }],
      timestamp: Date.now(),
    };
    broadcastAgentActivity();

    simulationTimeout = setTimeout(() => {
      simulatedAgentActivity = null;
      broadcastAgentActivity();
    }, 10000);
  }, durationMs);
}

function checkActiveAgentActivity() {
  if (simulatedAgentActivity) {
    return simulatedAgentActivity;
  }

  const now = Date.now();
  const home = os.homedir();

  // 1. Google Antigravity Sessions Scan
  try {
    const brainDirs = [
      ...(process.env.SOKO_AGENT_BRAIN_DIR || '').split(path.delimiter).filter(Boolean),
      path.join(home, '.gemini/antigravity-cli/brain'),
      path.join(home, '.gemini/antigravity/brain'),
      path.join(home, '.gemini/antigravity-ide/brain'),
    ];

    for (const bDir of brainDirs) {
      if (!fs.existsSync(bDir)) continue;
      try {
        const entries = fs.readdirSync(bDir, { withFileTypes: true });
        for (const e of entries) {
          if (!e.isDirectory() || e.name.startsWith('.')) continue;
          const sessionId = e.name;
          const regKey = `antigravity:${sessionId}`;
          const tPath = path.join(bDir, sessionId, '.system_generated/logs/transcript.jsonl');

          let stat = null;
          try {
            stat = fs.statSync(tPath);
          } catch {}

          if (!stat) continue;

          // Only scan transcripts modified recently (last 15 mins) or already active in registry
          const ageMs = now - stat.mtimeMs;
          if (ageMs > 15 * 60 * 1000 && !agentSessionRegistry.has(regKey)) {
            continue;
          }

          const parsed = parseAntigravitySession(tPath, stat, now, sessionId);
          const existing = agentSessionRegistry.get(regKey);

          // Check if this is a main agent that currently has active child subagents
          const hasActiveChildSubagent = !parsed.isSubagent && Array.from(agentSessionRegistry.values()).some(
            (s) => s.isSubagent && (s.parentSessionId === sessionId || s.parentSessionId === regKey) &&
                  (s.status === 'working' || s.status === 'thinking' || s.status === 'waiting')
          );

          if (hasActiveChildSubagent) {
            // Main agent coordinating running child subagents stays in waiting state
            agentSessionRegistry.set(regKey, {
              sessionId,
              agent: 'antigravity',
              name: 'Google Antigravity',
              status: 'waiting',
              detail: parsed.taskSummary ? `Coordinating: ${parsed.taskSummary}` : 'Waiting for subagents',
              message: parsed.taskSummary || 'Waiting for subagents',
              taskSummary: parsed.taskSummary,
              tokensUsed: parsed.turnTokens || 1400,
              workspace: parsed.workspace,
              workspaceName: parsed.workspaceName,
              isSubagent: false,
              parentSessionId: null,
              timestamp: stat.mtimeMs,
              mtimeMs: stat.mtimeMs,
            });
          } else if (parsed.isWaiting) {
            // Waiting session (active up to 5 minutes without transcript writes)
            if (ageMs <= 300000) {
              agentSessionRegistry.set(regKey, {
                sessionId,
                agent: 'antigravity',
                name: 'Google Antigravity',
                status: 'waiting',
                detail: parsed.detail,
                message: parsed.taskSummary || parsed.detail,
                taskSummary: parsed.taskSummary,
                tokensUsed: parsed.turnTokens || 1400,
                workspace: parsed.workspace,
                workspaceName: parsed.workspaceName,
                isSubagent: Boolean(parsed.isSubagent),
                parentSessionId: parsed.parentSessionId || null,
                timestamp: stat.mtimeMs,
                mtimeMs: stat.mtimeMs,
              });
            } else {
              agentSessionRegistry.delete(regKey);
            }
          } else if (parsed.isDone) {
            // Completed task
            if (now - stat.mtimeMs <= AGENT_COMPLETION_RETENTION_MS) {
              agentSessionRegistry.set(regKey, {
                sessionId,
                agent: 'antigravity',
                name: 'Google Antigravity',
                status: 'completed',
                detail: parsed.detail || (parsed.taskSummary ? `Done: ${parsed.taskSummary}` : 'Task completed successfully'),
                message: parsed.taskSummary || parsed.detail || 'Task completed successfully',
                taskSummary: parsed.taskSummary,
                tokensUsed: parsed.turnTokens || 1650,
                workspace: parsed.workspace,
                workspaceName: parsed.workspaceName,
                isSubagent: Boolean(parsed.isSubagent),
                parentSessionId: parsed.parentSessionId || null,
                timestamp: stat.mtimeMs,
                mtimeMs: stat.mtimeMs,
                expiresAt: now + AGENT_COMPLETION_RETENTION_MS,
              });
            } else {
              agentSessionRegistry.delete(regKey);
            }
          } else if (ageMs <= 8000) {
            // Actively working (transcript modified within last 8 seconds)
            agentSessionRegistry.set(regKey, {
              sessionId,
              agent: 'antigravity',
              name: 'Google Antigravity',
              status: 'working',
              detail: parsed.detail,
              message: parsed.taskSummary || parsed.detail,
              taskSummary: parsed.taskSummary,
              tokensUsed: parsed.turnTokens || 1200,
              workspace: parsed.workspace,
              workspaceName: parsed.workspaceName,
              isSubagent: Boolean(parsed.isSubagent),
              parentSessionId: parsed.parentSessionId || null,
              timestamp: stat.mtimeMs,
              mtimeMs: stat.mtimeMs,
            });
          } else if (existing && (existing.status === 'working' || existing.status === 'thinking' || existing.status === 'waiting') && ageMs <= AGENT_COMPLETION_RETENTION_MS + 8000) {
            // Transition from active working to completed when file write stops
            agentSessionRegistry.set(regKey, {
              sessionId,
              agent: 'antigravity',
              name: 'Google Antigravity',
              status: 'completed',
              detail: existing.taskSummary ? `Done: ${existing.taskSummary}` : 'Task completed successfully',
              message: existing.taskSummary || 'Task completed successfully',
              taskSummary: existing.taskSummary,
              tokensUsed: existing.tokensUsed || 1400,
              workspace: existing.workspace,
              workspaceName: existing.workspaceName,
              isSubagent: Boolean(existing.isSubagent),
              parentSessionId: existing.parentSessionId || null,
              timestamp: now,
              mtimeMs: stat.mtimeMs,
              expiresAt: now + AGENT_COMPLETION_RETENTION_MS,
            });
          }
        }
      } catch {}
    }
  } catch {}

  // 2. OpenAI Codex Sessions Scan
  try {
    const codexDirs = process.env.SOKO_CODEX_SESSIONS_DIR
      ? process.env.SOKO_CODEX_SESSIONS_DIR.split(path.delimiter).filter(Boolean)
      : [process.env.CODEX_HOME ? path.join(process.env.CODEX_HOME, 'sessions') : path.join(home, '.codex/sessions')];
    for (const codexBase of codexDirs) {
      if (fs.existsSync(codexBase)) {
        function scanCodexDir(dir, depth) {
          if (depth > 5) return;
          try {
            const files = fs.readdirSync(dir, { withFileTypes: true });
            for (const f of files) {
              const full = path.join(dir, f.name);
              if (f.isDirectory()) {
                scanCodexDir(full, depth + 1);
              } else if (f.name.startsWith('rollout-') && f.name.endsWith('.jsonl')) {
                try {
                  const s = fs.statSync(full);
                  const ageMs = now - s.mtimeMs;
                  const sessionId = f.name.replace(/^rollout-/, '').replace(/\.jsonl$/, '');
                  const regKey = `codex:${sessionId}`;

                  if (ageMs > 15 * 60 * 1000 && !agentSessionRegistry.has(regKey)) {
                    continue;
                  }

                  const cached = codexActivityCache.get(full);
                  let raw = '';
                  let parsed = cached?.mtimeMs === s.mtimeMs && cached?.size === s.size ? cached.data : null;
                  if (!parsed) {
                    raw = readCodexActivityTail(full, s.size);
                    parsed = parseCodexActivity(raw);
                    codexActivityCache.set(full, { mtimeMs: s.mtimeMs, size: s.size, data: parsed });
                  }
                  const { isDone, taskSummary, detail, finalMessage } = parsed;
                  const existing = agentSessionRegistry.get(regKey);
                  const codexTokens = parsed.tokensUsed > 0 ? parsed.tokensUsed : (existing?.tokensUsed || 0);
                let cwd = parsed.cwd;

                if (!cwd) {
                  const m = raw.match(/"cwd":"([^"]+)"/);
                  if (m) cwd = m[1];
                }
                if (!cwd && s.size > 0) {
                  const head = Buffer.alloc(Math.min(s.size, 4096));
                  const headFd = fs.openSync(full, 'r');
                  try {
                    fs.readSync(headFd, head, 0, head.length, 0);
                    const first = head.toString('utf8').split('\n')[0];
                    cwd = JSON.parse(first).payload?.cwd || '';
                  } catch {} finally {
                    fs.closeSync(headFd);
                  }
                }
                if (!cwd) {
                  cwd = process.env.SOKO_WORKSPACE || path.resolve(__dirname, '..') || process.cwd();
                }

                const workspaceName = cwd ? path.basename(cwd) : '';

                if (isDone) {
                  if (now - s.mtimeMs <= AGENT_COMPLETION_RETENTION_MS) {
                    agentSessionRegistry.set(regKey, {
                      sessionId,
                      agent: 'codex',
                      name: 'OpenAI Codex',
                      status: 'completed',
                      detail: finalMessage || detail || 'Task completed',
                      message: finalMessage || detail || 'Task completed',
                      taskSummary,
                      tokensUsed: codexTokens,
                      workspace: cwd,
                      workspaceName,
                      isSubagent: false,
                      parentSessionId: null,
                      timestamp: s.mtimeMs,
                      mtimeMs: s.mtimeMs,
                      expiresAt: s.mtimeMs + AGENT_COMPLETION_RETENTION_MS,
                    });
                  } else {
                    agentSessionRegistry.delete(regKey);
                  }
                } else if (ageMs <= 20 * 60 * 1000) {
                  agentSessionRegistry.set(regKey, {
                    sessionId,
                    agent: 'codex',
                    name: 'OpenAI Codex',
                    status: 'working',
                    detail,
                    message: detail,
                    taskSummary,
                    tokensUsed: codexTokens,
                    workspace: cwd,
                    workspaceName,
                    isSubagent: false,
                    parentSessionId: null,
                    timestamp: s.mtimeMs,
                    mtimeMs: s.mtimeMs,
                  });
                } else {
                  agentSessionRegistry.delete(regKey);
                }
              } catch {}
            }
          }
        } catch {}
      }
        scanCodexDir(codexBase, 0);
      }
    }
  } catch {}

  // 3. Anthropic Claude Sessions Scan
  try {
    const claudeDir = path.join(home, '.claude');
    if (fs.existsSync(claudeDir)) {
      function scanClaudeDir(dir, depth) {
        if (depth > 3) return;
        try {
          const entries = fs.readdirSync(dir, { withFileTypes: true });
          for (const e of entries) {
            const full = path.join(dir, e.name);
            if (e.isDirectory()) {
              scanClaudeDir(full, depth + 1);
            } else if (e.name.endsWith('.json') || e.name.endsWith('.jsonl')) {
              try {
                const s = fs.statSync(full);
                const ageMs = now - s.mtimeMs;
                const sessionId = path.basename(e.name, path.extname(e.name));
                const regKey = `claude:${sessionId}`;

                if (ageMs > 15 * 60 * 1000 && !agentSessionRegistry.has(regKey)) continue;

                let claudeTokens = 2100;
                let isDone = false;
                let summary = 'Claude completed task';

                const tailBuf = Buffer.alloc(Math.min(s.size, 16384));
                const fd = fs.openSync(full, 'r');
                const readBytes = Math.min(s.size, 16384);
                fs.readSync(fd, tailBuf, 0, readBytes, Math.max(0, s.size - readBytes));
                fs.closeSync(fd);
                const raw = tailBuf.toString('utf8');
                if (raw.includes('"completed"') || raw.includes('"status":"done"') || raw.includes('"finish_reason"')) {
                  isDone = true;
                }

                let claudeCwd = '';
                const cwdMatch = raw.match(/"cwd":"([^"]+)"/);
                if (cwdMatch) claudeCwd = cwdMatch[1];
                if (!claudeCwd) {
                  claudeCwd = process.env.SOKO_WORKSPACE || path.resolve(__dirname, '..') || process.cwd();
                }
                const claudeWsName = claudeCwd ? path.basename(claudeCwd) : '';

                if (isDone) {
                  if (now - s.mtimeMs <= AGENT_COMPLETION_RETENTION_MS) {
                    agentSessionRegistry.set(regKey, {
                      sessionId,
                      agent: 'claude',
                      name: 'Anthropic Claude',
                      status: 'completed',
                      detail: summary ? `Done: ${summary}` : 'Anthropic Claude: Task completed',
                      message: summary,
                      taskSummary: summary,
                      tokensUsed: claudeTokens,
                      workspace: claudeCwd,
                      workspaceName: claudeWsName,
                      isSubagent: false,
                      parentSessionId: null,
                      timestamp: s.mtimeMs,
                      mtimeMs: s.mtimeMs,
                      expiresAt: s.mtimeMs + AGENT_COMPLETION_RETENTION_MS,
                    });
                  } else {
                    agentSessionRegistry.delete(regKey);
                  }
                } else if (ageMs <= 8000) {
                  agentSessionRegistry.set(regKey, {
                    sessionId,
                    agent: 'claude',
                    name: 'Anthropic Claude',
                    status: 'working',
                    detail: summary ? `Working: ${summary}` : 'Reasoning and synthesizing context',
                    message: summary,
                    taskSummary: summary,
                    tokensUsed: claudeTokens,
                    workspace: claudeCwd,
                    workspaceName: claudeWsName,
                    isSubagent: false,
                    parentSessionId: null,
                    timestamp: s.mtimeMs,
                    mtimeMs: s.mtimeMs,
                  });
                } else if (existing && (existing.status === 'working' || existing.status === 'thinking' || existing.status === 'waiting') && ageMs <= AGENT_COMPLETION_RETENTION_MS + 8000) {
                  agentSessionRegistry.set(regKey, {
                    sessionId,
                    agent: 'claude',
                    name: 'Anthropic Claude',
                    status: 'completed',
                    detail: summary ? `Done: ${summary}` : 'Anthropic Claude: Task completed',
                    message: summary,
                    taskSummary: summary,
                    tokensUsed: claudeTokens,
                    workspace: claudeCwd,
                    workspaceName: claudeWsName,
                    isSubagent: false,
                    parentSessionId: null,
                    timestamp: now,
                    mtimeMs: s.mtimeMs,
                    expiresAt: now + AGENT_COMPLETION_RETENTION_MS,
                  });
                }
              } catch {}
            }
          }
        } catch {}
      }
      scanClaudeDir(claudeDir, 0);
    }
  } catch {}

  // 4. Prune expired sessions from registry
  for (const [key, session] of agentSessionRegistry.entries()) {
    if (session.status === 'completed' && session.expiresAt && now > session.expiresAt) {
      agentSessionRegistry.delete(key);
    } else if (session.status === 'working' && now - session.timestamp > 90000) {
      agentSessionRegistry.delete(key);
    } else if (session.status === 'waiting' && now - session.timestamp > 360000) {
      agentSessionRegistry.delete(key);
    }
  }

  // 5. Categorize & Sort Sessions
  const allSessions = Array.from(agentSessionRegistry.values());
  const workingSessions = allSessions.filter((s) => s.status === 'working' || s.status === 'thinking')
    .sort((a, b) => b.timestamp - a.timestamp);
  const waitingSessions = allSessions.filter((s) => s.status === 'waiting')
    .sort((a, b) => b.timestamp - a.timestamp);
  const completedSessions = allSessions.filter((s) => s.status === 'completed')
    .sort((a, b) => b.timestamp - a.timestamp);

  const activeSessions = [...workingSessions, ...waitingSessions];
  const visibleSessions = [...workingSessions, ...waitingSessions, ...completedSessions];
  const activeCount = activeSessions.length;

  // 6. Select Primary Active Session
  const mainWorking = workingSessions.filter((s) => !s.isSubagent);
  const mainWaiting = waitingSessions.filter((s) => !s.isSubagent);
  const mainCompleted = completedSessions.filter((s) => !s.isSubagent);

  const subWorking = workingSessions.filter((s) => s.isSubagent);
  const subWaiting = waitingSessions.filter((s) => s.isSubagent);
  const subCompleted = completedSessions.filter((s) => s.isSubagent);

  const hasActiveMain = mainWorking.length > 0 || mainWaiting.length > 0;
  const hasActiveSub = subWorking.length > 0 || subWaiting.length > 0;

  let primary = null;
  if (focusedSessionId) {
    const focused = visibleSessions.find((s) => s.sessionId === focusedSessionId) || null;
    if (focused) {
      if (focused.isSubagent && focused.status === 'completed' && hasActiveMain) {
        // A finished subagent must never set primary to completed while main agent is active/working
        primary = mainWorking[0] || mainWaiting[0];
      } else {
        primary = focused;
      }
    }
  }

  if (!primary) {
    // Priority order:
    // 1. Actively working main agent
    // 2. Actively working subagent
    // 3. Waiting main agent
    // 4. Waiting subagent
    // 5. Completed main agent (ONLY main agents trigger completion status!)
    if (mainWorking.length > 0) {
      primary = mainWorking[0];
    } else if (subWorking.length > 0) {
      primary = subWorking[0];
    } else if (mainWaiting.length > 0) {
      primary = mainWaiting[0];
    } else if (subWaiting.length > 0) {
      primary = subWaiting[0];
    } else if (mainCompleted.length > 0) {
      primary = mainCompleted[0];
    } else if (hasActiveMain) {
      primary = mainWorking[0] || mainWaiting[0];
    } else if (hasActiveSub) {
      primary = subWorking[0] || subWaiting[0];
    }
    // Subagents that finished must never set primary to completed on their own!
  }

  if (!primary) {
    const defaultWorkspace = getDefaultWorkspace();
    const defaultWorkspaceName = defaultWorkspace ? path.basename(defaultWorkspace) : '';
    return {
      agent: null,
      activeAgent: null,
      name: null,
      status: 'idle',
      detail: '',
      message: '',
      tokensUsed: 0,
      timestamp: now,
      workspace: defaultWorkspace,
      workspaceName: defaultWorkspaceName,
      isSubagent: false,
      parentSessionId: null,
      activeCount: 0,
      activeSessions: [],
    };
  }

  return {
    agent: primary.agent,
    activeAgent: primary.agent,
    name: primary.name,
    status: primary.status,
    detail: primary.detail,
    message: primary.message || primary.taskSummary || primary.detail,
    taskSummary: primary.taskSummary,
    tokensUsed: primary.tokensUsed || 0,
    timestamp: primary.timestamp,
    mtimeMs: primary.mtimeMs,
    sessionId: primary.sessionId,
    workspace: primary.workspace,
    workspaceName: primary.workspaceName,
    isSubagent: Boolean(primary.isSubagent),
    parentSessionId: primary.parentSessionId || null,
    activeCount,
    activeSessions: visibleSessions.map((s) => ({
      sessionId: s.sessionId,
      agent: s.agent,
      name: s.name,
      status: s.status,
      detail: s.detail,
      message: s.message || s.taskSummary || s.detail,
      taskSummary: s.taskSummary,
      tokensUsed: s.tokensUsed || 0,
      workspace: s.workspace,
      workspaceName: s.workspaceName,
      timestamp: s.timestamp,
      mtimeMs: s.mtimeMs,
      isSubagent: Boolean(s.isSubagent),
      parentSessionId: s.parentSessionId || null,
    })),
  };
}

function checkAndNotifyAgentCompletion(active) {
  if (!active || !Array.isArray(active.activeSessions)) return;
  if (!completionBaselineInitialized) {
    // Existing completed transcripts are history, not new task completions.
    for (const session of active.activeSessions) {
      if (session.status === 'completed') {
        notifiedAgentCompletions.set(session.sessionId,
          `${session.mtimeMs || session.timestamp || 0}:${session.taskSummary || session.message || ''}`);
      }
    }
    completionBaselineInitialized = true;
    return;
  }
  for (const s of active.activeSessions) {
    const sId = s.sessionId;
    const revision = `${s.mtimeMs || s.timestamp || 0}:${s.taskSummary || s.message || ''}`;
    if (s.status === 'completed' && notifiedAgentCompletions.get(sId) !== revision) {
      notifiedAgentCompletions.set(sId, revision);
      if (notifiedAgentCompletions.size > 500) {
        notifiedAgentCompletions.delete(notifiedAgentCompletions.keys().next().value);
      }
      if (s.isSubagent) {
        // NEVER emit completion notification for subagents!
        // Only main agent sessions may trigger task completion notifications.
        console.log(`[Bridge Agent] Suppressed completion notification for subagent session ${sId}`);
      } else {
        const summaryMsg = s.message || s.taskSummary || 'Agent execution completed successfully';
        const notifPacket = {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'NOTIFICATION_POST',
          payload: {
            id: `agent-done-${sId}-${Date.now()}`,
            appName: s.name || s.agent || 'Google Antigravity',
            packageName: 'com.soko.agent',
            title: `${s.name || 'Agent'} Finished Task`,
            body: summaryMsg,
            message: summaryMsg,
            priority: 'high',
            timestamp: Date.now(),
            isAgentDone: true,
            isTaskDone: true,
            sessionId: sId,
            completionRevision: revision,
            isSubagent: false,
          },
        };

        // Broadcast to ALL connected authorized clients (phone companion, desktop HUD)
        broadcastPacket(notifPacket);

        console.log(`[Bridge Agent] Notification broadcast: Task finished for main agent session ${sId}`);
      }
    }
  }
}

function broadcastAgentActivity() {
  const current = checkActiveAgentActivity();
  currentAgentActivity = current;
  const sessionIds = (current.activeSessions || []).map((s) => `${s.sessionId}:${s.status}:${s.detail}`).join('|');
  lastAgentStateKey = `${current.agent}-${current.status}-${current.detail}-${current.tokensUsed}-${current.message}-${current.activeCount}-${sessionIds}`;
  checkAndNotifyAgentCompletion(current);
  broadcastPacket({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'AGENT_ACTIVITY_STATUS',
    payload: current,
  });
}

// Background CLI agent watcher loop (every 1.5s)
setInterval(() => {
  const active = checkActiveAgentActivity();
  const sessionIds = (active.activeSessions || []).map((s) => `${s.sessionId}:${s.status}:${s.detail}`).join('|');
  const key = `${active.agent}-${active.status}-${active.detail}-${active.tokensUsed}-${active.message}-${active.activeCount}-${sessionIds}`;
  if (key !== lastAgentStateKey) {
    lastAgentStateKey = key;
    broadcastAgentActivity();
  }

  // Check for agent completion: when terminal streaming is on, also send notifications when agent is done
  checkAndNotifyAgentCompletion(active);

  // Stream real-time transcript deltas to mobile clients ONLY when requested
  if (agentSessionManager && activeStreamSubscribers.size > 0) {
    for (const [sId, subscribers] of activeStreamSubscribers.entries()) {
      if (!subscribers || subscribers.size === 0) continue;

      // Filter out dead or closed sockets
      for (const sock of Array.from(subscribers)) {
        if (!isSocketOpen(sock)) {
          subscribers.delete(sock);
        }
      }
      if (subscribers.size === 0) {
        activeStreamSubscribers.delete(sId);
        activeSubscribedSessions.delete(sId);
        continue;
      }

      const curOffset = activeSessionCursors.get(sId) || 0;
      const delta = agentSessionManager.readDelta(sId, curOffset);
      if (delta && delta.events && delta.events.length > 0) {
        activeSessionCursors.set(sId, delta.newCursor);
        const chunkPacket = {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'AGENT_TRANSCRIPT_CHUNK',
          payload: {
            sessionId: sId,
            newCursor: delta.newCursor,
            events: delta.events,
          },
        };
        for (const sock of subscribers) {
          if (isSocketOpen(sock) && sock.isAuthorized) {
            sendWsPacket(sock, chunkPacket);
          }
        }
      } else if (delta && delta.newCursor) {
        activeSessionCursors.set(sId, delta.newCursor);
      }
    }
  }
}, 400);


// Step 11 (S-04): Strict shell-free CLI execution whitelist (pure JS handlers + execFile tuples)
function runExecFileText(file, args, opts) {
  return new Promise((resolve) => {
    execFile(file, args, { ...opts, shell: false }, (error, stdout, stderr) => {
      resolve({ error, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

function formatSysinfoOutput() {
  const isWin = os.platform() === 'win32';
  const totalMemGb = (os.totalmem() / (1024 ** 3)).toFixed(1);
  const freeMemGb = (os.freemem() / (1024 ** 3)).toFixed(1);
  const usedMemGb = (Number(totalMemGb) - Number(freeMemGb)).toFixed(1);
  const uptimeHrs = Math.floor(os.uptime() / 3600);
  const uptimeMins = Math.floor((os.uptime() % 3600) / 60);
  const osDesc = isWin
    ? `Windows ${os.release()} (${os.arch()})`
    : `${os.type()} ${os.release()} (${os.arch()})`;
  const uptimeDesc = `up ${uptimeHrs} hour${uptimeHrs === 1 ? '' : 's'}, ${uptimeMins} minute${uptimeMins === 1 ? '' : 's'}`;
  const memDesc = `RAM: ${usedMemGb}GB / ${totalMemGb}GB (free: ${freeMemGb}GB)`;
  return `OS: ${osDesc}\nUptime: ${uptimeDesc}\n${memDesc}`;
}

function formatMemOutput() {
  const totalMb = os.totalmem() / (1024 * 1024);
  const freeMb = os.freemem() / (1024 * 1024);
  const usedMb = Math.max(0, totalMb - freeMb);
  const pct = totalMb > 0 ? ((usedMb / totalMb) * 100).toFixed(1) : '0.0';
  return `Total: ${totalMb.toFixed(1)} MB\nUsed:  ${usedMb.toFixed(1)} MB (${pct}%)\nFree:  ${freeMb.toFixed(1)} MB`;
}

function formatNetStatsOutput() {
  const ifaces = os.networkInterfaces();
  const lines = [];
  for (const [name, entries] of Object.entries(ifaces)) {
    if (!Array.isArray(entries)) continue;
    const addrs = entries.filter((e) => !e.internal).map((e) => `${e.family}:${e.address}`);
    if (addrs.length > 0) lines.push(`${name}: ${addrs.join(', ')}`);
  }
  return lines.length > 0 ? lines.join('\n') : 'No active external network interfaces.';
}

function formatBatteryOutput() {
  if (os.platform() === 'linux') {
    try {
      const supplyDir = '/sys/class/power_supply';
      if (fs.existsSync(supplyDir)) {
        const bats = fs.readdirSync(supplyDir).filter((n) => n.startsWith('BAT'));
        if (bats.length > 0) {
          const capPath = path.join(supplyDir, bats[0], 'capacity');
          const statusPath = path.join(supplyDir, bats[0], 'status');
          const cap = fs.existsSync(capPath) ? fs.readFileSync(capPath, 'utf8').trim() : '?';
          const status = fs.existsSync(statusPath) ? fs.readFileSync(statusPath, 'utf8').trim() : 'Unknown';
          return `Battery (${bats[0]}): ${cap}% (${status})`;
        }
      }
    } catch {}
  }
  return 'AC Desktop Power (Online)';
}

const CLI_WHITELIST = Object.freeze({
  'sysinfo': Object.freeze({
    title: 'System Specs & Health',
    handler: formatSysinfoOutput,
  }),
  'mem': Object.freeze({
    title: 'Memory & Swap Telemetry',
    handler: formatMemOutput,
  }),
  'disk': Object.freeze({
    title: 'Storage & Filesystems',
    file: 'df',
    args: Object.freeze(['-h', '-x', 'tmpfs', '-x', 'devtmpfs']),
    fileWin: 'powershell',
    argsWin: Object.freeze(['-NoProfile', '-NonInteractive', '-Command', "Get-CimInstance Win32_LogicalDisk | Where-Object DriveType -eq 3 | Select-Object DeviceID, @{N='Size(GB)';E={[Math]::Round($_.Size/1GB,1)}}, @{N='Free(GB)';E={[Math]::Round($_.FreeSpace/1GB,1)}}, @{N='Used(%)';E={[Math]::Round((($_.Size-$_.FreeSpace)/$_.Size)*100,1)}} | Format-Table -AutoSize"]),
  }),
  'top-procs': Object.freeze({
    title: 'Top CPU Processes',
    file: 'ps',
    args: Object.freeze(['-eo', 'pid,comm,%cpu,%mem', '--sort=-%cpu']),
    transform: (out) => out.split('\n').slice(0, 6).join('\n'),
    fileWin: 'powershell',
    argsWin: Object.freeze(['-NoProfile', '-NonInteractive', '-Command', "Get-Process | Sort-Object CPU -Descending | Select-Object -First 6 Id, ProcessName, CPU, @{N='WorkingSet(MB)';E={[Math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize"]),
  }),
  'battery': Object.freeze({
    title: 'Power & Battery',
    handler: formatBatteryOutput,
  }),
  'net-stats': Object.freeze({
    title: 'Network Interfaces',
    handler: formatNetStatsOutput,
  }),
  'ports': Object.freeze({
    title: 'Active Ports & Services',
    file: 'ss',
    args: Object.freeze(['-tlpn']),
    transform: (out) => {
      const matched = out.split('\n').filter((l) => /:(8766|3000|5173)\b/.test(l));
      return matched.length > 0 ? matched.join('\n') : 'Soko Bridge active on :8766';
    },
    fileWin: 'netstat',
    argsWin: Object.freeze(['-ano']),
  }),
  'git-status': Object.freeze({
    title: 'Git Status & Workspace',
    asyncHandler: async (opts) => {
      const st = await runExecFileText('git', ['status', '-s'], opts);
      const lg = await runExecFileText('git', ['log', '-1', '--oneline'], opts);
      const parts = [st.stdout.trim(), lg.stdout.trim()].filter(Boolean);
      return { error: st.error && lg.error ? st.error : null, stdout: parts.join('\n'), stderr: st.stderr || lg.stderr };
    },
  }),
  'status': Object.freeze({
    title: 'Antigravity Status',
    asyncHandler: async (opts) => {
      const agy = await runExecFileText('agy', ['status'], opts);
      if (!agy.error && agy.stdout.trim()) return agy;
      const br = await runExecFileText('git', ['branch', '--show-current'], opts);
      return { error: null, stdout: [process.version, br.stdout.trim()].filter(Boolean).join('\n'), stderr: '' };
    },
  }),
  'agy-status': Object.freeze({
    title: 'Antigravity Status',
    asyncHandler: async (opts) => {
      const agy = await runExecFileText('agy', ['status'], opts);
      if (!agy.error && agy.stdout.trim()) return agy;
      const br = await runExecFileText('git', ['branch', '--show-current'], opts);
      return { error: null, stdout: [process.version, br.stdout.trim()].filter(Boolean).join('\n'), stderr: '' };
    },
  }),
});

/**
 * Validates inbound packet framing, magic bytes, clock drift, and safe packetId format.
 * Per-principal/device+epoch replay checks live in handleWsMessage (Step 08).
 */
function validateInboundPacket(packet) {
  if (!packet || typeof packet !== 'object' || Array.isArray(packet)) {
    return { valid: false, reason: 'Malformed JSON packet structure' };
  }

  // 1. Magic bytes enforcement ('SK')
  if (packet.magic !== 'SK') {
    return { valid: false, reason: `Invalid magic bytes: expected 'SK', got '${packet.magic}'` };
  }

  // 2. Clock skew / timestamp drift check (±60 seconds rule)
  if (packet.timestamp !== undefined) {
    if (typeof packet.timestamp !== 'number' || !Number.isFinite(packet.timestamp) || packet.timestamp <= 0) {
      return { valid: false, reason: 'INVALID_TIMESTAMP' };
    }
    const drift = Math.abs(Date.now() - packet.timestamp);
    if (drift > MAX_TIMESTAMP_DRIFT_MS) {
      return { valid: false, reason: `Timestamp drift exceeded: ${drift}ms > ${MAX_TIMESTAMP_DRIFT_MS}ms` };
    }
  }

  // 3. Validate packetId is a safe non-negative integer when provided
  if (packet.packetId !== undefined && (!Number.isSafeInteger(packet.packetId) || packet.packetId < 0)) {
    return { valid: false, reason: 'INVALID_PACKET_ID' };
  }

  return { valid: true };
}

/**
 * Sanitizes file destination paths to strictly forbid directory traversal attacks (../../),
 * hidden files, shell special characters, and path escapes outside the sandbox.
 */
function sanitizeAndResolveUploadPath(rawFilename) {
  if (!rawFilename || typeof rawFilename !== 'string') {
    return null;
  }

  // Always reduce filename to its safe basename to strictly eliminate directory traversal.
  // Strip trailing dots/spaces (Windows Win32 aliasing) and disallowed chars.
  const rawBase = path.basename(rawFilename.replace(/\\/g, '/')).replace(/[.\s]+$/, '');
  const baseOnly = rawBase.replace(/[^a-zA-Z0-9.\-_]/g, '').replace(/\.+$/, '');
  if (!baseOnly || baseOnly === '..' || baseOnly.startsWith('.')) {
    console.warn(`[Security Alert] Sandbox escape or invalid filename blocked: ${rawFilename}`);
    return null;
  }

  // Reject literal *.part names so user uploads cannot masquerade as hidden temp buffers
  if (/\.part$/i.test(baseOnly)) {
    console.warn(`[Security Alert] Reserved .part filename blocked: ${rawFilename}`);
    return null;
  }

  // Block reserved Windows DOS device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
  const nameWithoutExt = baseOnly.split('.')[0].toUpperCase();
  const DOS_RESERVED = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
  if (DOS_RESERVED.test(nameWithoutExt)) {
    console.warn(`[Security Alert] Reserved Windows device name blocked: ${rawFilename}`);
    return null;
  }

  const finalPath = path.resolve(TRANSFERS_DIR, baseOnly);
  const partPath = path.resolve(TRANSFERS_DIR, `.soko-tmp-${baseOnly}.part`);

  // Strict sandbox containment check (case-insensitive on Windows/macOS)
  const resolvedTransfers = path.resolve(TRANSFERS_DIR);
  const foldCase = os.platform() === 'win32' || os.platform() === 'darwin';
  const normFinal = foldCase ? finalPath.toLowerCase() : finalPath;
  const normTransfers = foldCase ? (resolvedTransfers + path.sep).toLowerCase() : (resolvedTransfers + path.sep);
  const normTransfersExact = foldCase ? resolvedTransfers.toLowerCase() : resolvedTransfers;

  if (!normFinal.startsWith(normTransfers) && normFinal !== normTransfersExact) {
    console.warn(`[Security Alert] Sandbox escape attempt blocked: ${rawFilename}`);
    return null;
  }

  return { cleanFilename: baseOnly, finalPath, partPath };
}

function resolveSafeExistingTransferPath(rawFilename) {
  const pathInfo = sanitizeAndResolveUploadPath(rawFilename);
  if (!pathInfo) return null;
  try {
    const realTransfersDir = ensureSafeTransfersDir(TRANSFERS_DIR);
    const candidatePath = path.join(realTransfersDir, pathInfo.cleanFilename);
    const stat = fs.lstatSync(candidatePath);
    if (stat.isSymbolicLink() || !stat.isFile()) return null;
    const realFinal = fs.realpathSync(candidatePath);
    const foldCase = os.platform() === 'win32' || os.platform() === 'darwin';
    const normFinal = foldCase ? realFinal.toLowerCase() : realFinal;
    const normRoot = foldCase ? (realTransfersDir + path.sep).toLowerCase() : (realTransfersDir + path.sep);
    if (!normFinal.startsWith(normRoot)) return null;
    return { cleanFilename: pathInfo.cleanFilename, finalPath: realFinal };
  } catch {
    return null;
  }
}

function getMimeType(filename) {
  const ext = path.extname(filename || '').toLowerCase();
  const mimeMap = {
    '.apk': 'application/vnd.android.package-archive',
    '.mp3': 'audio/mpeg',
    '.opus': 'audio/ogg',
    '.wav': 'audio/wav',
    '.ogg': 'audio/ogg',
    '.m4a': 'audio/mp4',
    '.flac': 'audio/flac',
    '.aac': 'audio/aac',
    '.mp4': 'video/mp4',
    '.webm': 'video/webm',
    '.mkv': 'video/x-matroska',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.png': 'image/png',
    '.gif': 'image/gif',
    '.webp': 'image/webp',
    '.svg': 'image/svg+xml',
    '.pdf': 'application/pdf',
    '.txt': 'text/plain; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.zip': 'application/zip',
  };
  return mimeMap[ext] || 'application/octet-stream';
}

// ------------------------------------------------------------------------------
// Soko YouTube & YT-Music Offline Connector Auto-Discovery & Safe Process Supervisor
// ------------------------------------------------------------------------------
let musicConnectorProcess = null;
let musicConnectorRestartCount = 0;
let musicConnectorRestartTimer = null;
let musicConnectorDisabled = false;

function findMusicConnector() {
  const candidates = [
    process.env.SOKO_MUSIC_CONNECTOR_DIR,
    path.resolve(__dirname, '../../soko-music-connector'),
    path.resolve(process.cwd(), '../soko-music-connector'),
    path.resolve(os.homedir(), 'coding/soko-music-connector'),
    path.resolve(os.homedir(), '.config/soko/soko-music-connector'),
    path.join(process.resourcesPath || '', 'soko-music-connector'),
  ].filter(Boolean);

  for (const dir of candidates) {
    try {
      if (fs.existsSync(dir)) {
        const daemonPath = path.join(dir, 'daemon.py');
        if (fs.existsSync(daemonPath) && fs.statSync(daemonPath).isFile()) {
          return {
            dir: path.resolve(dir),
            daemonPath: path.resolve(daemonPath),
          };
        }
      }
    } catch {}
  }
  return null;
}

function getMusicCacheDir() {
  const connectorInfo = findMusicConnector();
  if (connectorInfo) {
    const cfgPath = path.join(connectorInfo.dir, 'config.json');
    if (fs.existsSync(cfgPath)) {
      try {
        const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
        if (cfg && cfg.music_cache_dir && fs.existsSync(cfg.music_cache_dir)) {
          return path.resolve(cfg.music_cache_dir);
        }
      } catch {}
    }
    const defaultMusicDir = path.join(connectorInfo.dir, 'music');
    if (fs.existsSync(defaultMusicDir)) {
      return path.resolve(defaultMusicDir);
    }
  }
  return path.resolve(TRANSFERS_DIR, 'music');
}

function isConnectorProcessRunning() {
  if (musicConnectorProcess && !musicConnectorProcess.killed) return true;
  if (process.platform === 'linux' || process.platform === 'darwin') {
    try {
      const myPid = process.pid;
      const out = execSync('pgrep -f "[p]ython3.*daemon\\.py"', {
        encoding: 'utf8',
        timeout: 800,
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      const pids = out.split('\n').map(p => parseInt(p.trim(), 10)).filter(p => !isNaN(p) && p !== myPid);
      if (pids.length > 0) return true;
    } catch {}
  } else if (process.platform === 'win32') {
    try {
      const out = execSync('tasklist /FI "IMAGENAME eq python.exe" /FO CSV /NH', {
        encoding: 'utf8',
        timeout: 1000,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      if (out && out.toLowerCase().includes('python.exe')) return true;
    } catch {}
  }
  return false;
}

function ensureMusicConnectorDaemon() {
  if (musicConnectorDisabled) return;

  const connectorInfo = findMusicConnector();
  if (!connectorInfo) {
    console.log('[Music Connector] soko-music-connector not detected; using standard browser audio flow.');
    return;
  }

  // If already running (either spawned previously or run independently by user), do not duplicate
  if (isConnectorProcessRunning()) {
    console.log('[Music Connector] Active daemon process already running; attaching to existing instance.');
    return;
  }

  // Validate Python 3 is available
  try {
    execSync('python3 --version', { timeout: 1000, stdio: ['ignore', 'ignore', 'ignore'] });
  } catch (err) {
    console.warn('[Music Connector] python3 not available in PATH; skipping connector daemon (standard audio active).');
    musicConnectorDisabled = true;
    return;
  }

  const userPath = [
    path.join(os.homedir(), '.local/bin'),
    process.env.PATH || '',
  ].filter(Boolean).join(':');

  const env = {
    ...process.env,
    PATH: userPath,
    PYTHONUNBUFFERED: '1',
    SOKO_BRIDGE_HTTP_URL: `http://127.0.0.1:${PORT}`,
    SOKO_BRIDGE_WS_URL: `ws://127.0.0.1:${PORT}`,
  };

  const isSnap = !!process.env.SNAP || (fs.existsSync('/proc/self/attr/current') && (() => {
    try { return fs.readFileSync('/proc/self/attr/current', 'utf8').includes('snap.'); } catch { return false; }
  })());

  const useSystemdRun = isSnap && (() => {
    try {
      execSync('systemd-run --user --version', { timeout: 1000, stdio: ['ignore', 'ignore', 'ignore'] });
      return true;
    } catch { return false; }
  })();

  try {
    let spawnCmd = 'python3';
    let spawnArgs = [connectorInfo.daemonPath];

    if (useSystemdRun) {
      spawnCmd = 'systemd-run';
      spawnArgs = [
        '--user',
        '--same-dir',
        '--pipe',
        '--quiet',
        `--setenv=PATH=${userPath}`,
        'python3',
        connectorInfo.daemonPath,
      ];
    }

    console.log(`[Music Connector] Auto-launching safe daemon from ${connectorInfo.dir}...`);
    const proc = spawn(spawnCmd, spawnArgs, {
      cwd: connectorInfo.dir,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: false,
    });

    musicConnectorProcess = proc;

    proc.stdout.on('data', (data) => {
      const line = data.toString().trim();
      if (line) {
        console.log(`[Music Connector] ${line}`);
      }
    });

    proc.stderr.on('data', (data) => {
      const line = data.toString().trim();
      if (line) {
        console.warn(`[Music Connector:Err] ${line}`);
      }
    });

    proc.on('exit', (code, signal) => {
      console.log(`[Music Connector] Daemon process exited (code: ${code}, signal: ${signal})`);
      musicConnectorProcess = null;

      // Resilient supervision: Allow up to 3 restarts within backoff window if unexpected exit
      if (code !== 0 && !musicConnectorDisabled) {
        musicConnectorRestartCount++;
        if (musicConnectorRestartCount <= 3) {
          const delay = musicConnectorRestartCount * 2500;
          console.log(`[Music Connector] Scheduling restart attempt ${musicConnectorRestartCount}/3 in ${delay}ms...`);
          musicConnectorRestartTimer = setTimeout(() => {
            ensureMusicConnectorDaemon();
          }, delay);
        } else {
          console.warn('[Music Connector] Maximum restarts exceeded; disabling auto-launch (fallback to standard audio flow).');
          musicConnectorDisabled = true;
        }
      }
    });

    proc.on('error', (err) => {
      console.warn('[Music Connector] Failed to spawn daemon:', err.message);
      musicConnectorProcess = null;
      musicConnectorDisabled = true;
    });

  } catch (err) {
    console.warn('[Music Connector] Exception launching daemon:', err.message);
    musicConnectorDisabled = true;
  }
}

function cleanupMusicConnector() {
  if (musicConnectorRestartTimer) {
    clearTimeout(musicConnectorRestartTimer);
    musicConnectorRestartTimer = null;
  }
  if (musicConnectorProcess) {
    console.log('[Music Connector] Gracefully stopping music connector daemon...');
    try {
      musicConnectorProcess.kill('SIGTERM');
      const p = musicConnectorProcess;
      setTimeout(() => {
        try {
          if (p && !p.killed) p.kill('SIGKILL');
        } catch {}
      }, 1000);
    } catch {}
    musicConnectorProcess = null;
  }
}

process.on('SIGINT', () => {
  if (mdnsAdvertiser) {
    try { mdnsAdvertiser.stop(); } catch {}
  }
  cleanupMusicConnector();
  process.exit(0);
});

process.on('SIGTERM', () => {
  if (mdnsAdvertiser) {
    try { mdnsAdvertiser.stop(); } catch {}
  }
  cleanupMusicConnector();
  process.exit(0);
});

process.on('exit', () => {
  linuxPlayer?.stop();
  if (mdnsAdvertiser) {
    try { mdnsAdvertiser.stop(); } catch {}
  }
  cleanupMusicConnector();
});

function resolveMusicFilePath(filename) {
  const safeFilename = path.basename(filename || '');
  if (!safeFilename || safeFilename === '.' || safeFilename === '..') return null;

  const checkDir = (dir) => {
    try {
      const dirStat = fs.lstatSync(dir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return null;
      const realDir = fs.realpathSync(dir);
      const candidate = path.join(dir, safeFilename);
      const st = fs.lstatSync(candidate);
      if (st.isSymbolicLink() || !st.isFile()) return null;
      const realFile = fs.realpathSync(candidate);
      const rel = path.relative(realDir, realFile);
      if (rel.startsWith('..') || path.isAbsolute(rel)) return null;
      return realFile;
    } catch {
      return null;
    }
  };

  return checkDir(getMusicCacheDir()) || checkDir(path.join(TRANSFERS_DIR, 'music'));
}

function openFileOrFolder(targetPath) {
  if (process.env.NODE_ENV === 'test' || process.env.CI || process.env.SOKO_SUPPRESS_OPEN === '1') {
    console.log(`[Bridge] (Test mode) Suppressed file manager launch for: ${targetPath}`);
    return;
  }
  const platform = process.platform;
  let file = null;
  let args = [];
  if (platform === 'linux') {
    file = 'xdg-open';
    args = [targetPath];
  } else if (platform === 'darwin') {
    file = 'open';
    args = [targetPath];
  } else if (platform === 'win32') {
    file = 'explorer.exe';
    args = [targetPath];
  }
  if (file) {
    execFile(file, args, { shell: false }, (err) => {
      if (err) console.warn('[Bridge] Open error:', err.message);
      else console.log(`[Bridge] Opened: ${targetPath}`);
    });
  }
}

// Step 09/10: Bounded upload policy, admission controller, and isolated per-transfer map
const UPLOAD_POLICY = resolveUploadPolicy(process.env);
const uploadAdmission = createUploadAdmissionController(UPLOAD_POLICY);

// Map<transferId, { id, ownerKey, isLoopbackOwner, deviceId, filename, partPath, writeStream, totalBytes, bytesTransferred, cancel }>
const activeUploads = new Map();

// Active simulated transfer state (kept separate from real concurrent uploads)
let activeTransferSession = {
  id: null,
  filename: null,
  timer: null,
  writeStream: null,
  partPath: null,
  totalBytes: 52000000,
  bytesTransferred: 0,
  ownerKey: 'loopback-desktop',
};

function resolveHttpAuthorizedOwner(req) {
  const remoteIp = req && req.socket ? req.socket.remoteAddress : '';
  const isLocal = (remoteIp === '127.0.0.1' || remoteIp === '::1' || remoteIp === '::ffff:127.0.0.1')
    && !(req && req.headers && req.headers['x-simulate-remote-ip']);
  if (isLocal) {
    return { deviceKey: 'loopback-desktop', isLoopback: true, deviceId: null };
  }
  if (req && req._authDeviceId) {
    return { deviceKey: `device:${req._authDeviceId}`, isLoopback: false, deviceId: req._authDeviceId };
  }
  return null;
}

function resolveWsAuthorizedOwner(socket) {
  if (!socket) return null;
  if (socket.isLocalDesktop) {
    return { deviceKey: 'loopback-desktop', isLoopback: true, deviceId: null };
  }
  if (socket.isAuthorized && socket.deviceId) {
    return { deviceKey: `device:${socket.deviceId}`, isLoopback: false, deviceId: socket.deviceId };
  }
  return null;
}

function cancelSimulatedTransfer(reason = 'Cancelled by user', broadcast = true) {
  if (activeTransferSession.timer) {
    clearInterval(activeTransferSession.timer);
    activeTransferSession.timer = null;
  }

  if (activeTransferSession.writeStream) {
    try {
      activeTransferSession.writeStream.destroy();
    } catch {}
    activeTransferSession.writeStream = null;
  }

  if (activeTransferSession.partPath && fs.existsSync(activeTransferSession.partPath)) {
    try {
      fs.unlinkSync(activeTransferSession.partPath);
      console.log(`[Bridge Transfer Cleanup] Removed partial buffer: ${activeTransferSession.partPath}`);
    } catch (e) {
      console.error('[Bridge Transfer Cleanup Error]', e);
    }
  }

  if (broadcast) {
    broadcastPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'FILE_CANCEL',
      payload: {
        id: activeTransferSession.id || 'transfer-1',
        filename: activeTransferSession.filename || 'mobile-transfer.apk',
        status: 'cancelled',
        error: reason,
      },
    });
    console.log(`[Bridge Transfer] Transfer cancelled: ${reason}`);
  }

  activeTransferSession.id = null;
  activeTransferSession.filename = null;
  activeTransferSession.partPath = null;
  activeTransferSession.bytesTransferred = 0;
}

function cancelTransferForOwner(owner, requestedId, reason = 'Cancelled by user', broadcast = true) {
  const targetId = typeof requestedId === 'string' && requestedId.trim() ? requestedId.trim() : null;

  if (targetId) {
    const upload = activeUploads.get(targetId);
    if (upload) {
      if (!owner.isLoopback && upload.ownerKey !== owner.deviceKey) {
        return { ok: false, status: 403, code: 'FORBIDDEN_TRANSFER_OWNER', error: 'Not authorized to cancel another device\'s transfer.' };
      }
      upload.cancel(reason, broadcast);
      return { ok: true, id: targetId, cancelled: 1 };
    }
    if (activeTransferSession.timer && activeTransferSession.id === targetId) {
      if (!owner.isLoopback && activeTransferSession.ownerKey !== owner.deviceKey) {
        return { ok: false, status: 403, code: 'FORBIDDEN_TRANSFER_OWNER', error: 'Not authorized to cancel another device\'s transfer.' };
      }
      cancelSimulatedTransfer(reason, broadcast);
      return { ok: true, id: targetId, cancelled: 1 };
    }
    return { ok: false, status: 404, code: 'TRANSFER_NOT_FOUND', error: `Transfer not found: ${targetId}` };
  }

  // Omitted transferId: scope strictly to caller's own active transfer(s)
  const ownedUploads = Array.from(activeUploads.values()).filter((u) => u.ownerKey === owner.deviceKey);
  const ownedSim = activeTransferSession.timer && activeTransferSession.ownerKey === owner.deviceKey;
  const ownedCount = ownedUploads.length + (ownedSim ? 1 : 0);

  if (ownedCount === 1) {
    if (ownedUploads.length === 1) {
      ownedUploads[0].cancel(reason, broadcast);
      return { ok: true, id: ownedUploads[0].id, cancelled: 1 };
    }
    const simId = activeTransferSession.id;
    cancelSimulatedTransfer(reason, broadcast);
    return { ok: true, id: simId, cancelled: 1 };
  }

  if (ownedCount === 0 && owner.isLoopback) {
    const totalCount = activeUploads.size + (activeTransferSession.timer ? 1 : 0);
    if (totalCount === 0) {
      return { ok: true, id: null, cancelled: 0 };
    }
    if (totalCount === 1) {
      if (activeUploads.size === 1) {
        const sole = activeUploads.values().next().value;
        sole.cancel(reason, broadcast);
        return { ok: true, id: sole.id, cancelled: 1 };
      }
      const simId = activeTransferSession.id;
      cancelSimulatedTransfer(reason, broadcast);
      return { ok: true, id: simId, cancelled: 1 };
    }
    const activeTransferIds = Array.from(activeUploads.keys());
    if (activeTransferSession.timer && activeTransferSession.id) activeTransferIds.push(activeTransferSession.id);
    return {
      ok: false,
      status: 409,
      code: 'TRANSFER_ID_REQUIRED',
      error: 'Multiple transfers are active; specify transferId to cancel.',
      activeTransferIds,
    };
  }

  if (ownedCount > 1) {
    const ids = ownedUploads.map((u) => u.id);
    if (ownedSim && activeTransferSession.id) ids.push(activeTransferSession.id);
    return {
      ok: false,
      status: 409,
      code: 'TRANSFER_ID_REQUIRED',
      error: 'Multiple transfers are active; specify transferId to cancel.',
      activeTransferIds: ids,
    };
  }

  return { ok: true, id: null, cancelled: 0 };
}

function cancelActiveTransfer(reason = 'Cancelled by user', broadcast = true) {
  if (activeTransferSession.timer || activeTransferSession.writeStream || activeTransferSession.partPath) {
    cancelSimulatedTransfer(reason, broadcast);
    return;
  }
  if (activeUploads.size === 1) {
    const sole = activeUploads.values().next().value;
    sole.cancel(reason, broadcast);
  }
}

function shutdownActiveTransfers(reason = 'Bridge shutting down') {
  for (const upload of Array.from(activeUploads.values())) {
    try {
      upload.cancel(reason, true);
    } catch {}
  }
  if (activeTransferSession.timer || activeTransferSession.writeStream || activeTransferSession.partPath) {
    try {
      cancelSimulatedTransfer(reason, true);
    } catch {}
  }
}

function startSimulatedTransfer(filename = 'soko-v1.0.0-release.apk', ownerKey = 'loopback-desktop', isLoopback = true) {
  if (activeUploads.size > 0) {
    return false;
  }
  if (activeTransferSession.timer && !isLoopback && activeTransferSession.ownerKey !== ownerKey) {
    return false;
  }
  const safePath = sanitizeAndResolveUploadPath(filename);
  const safeFilename = safePath ? safePath.cleanFilename : 'soko-v1.0.0-release.apk';
  cancelSimulatedTransfer('Restarting transfer');
  activeTransferSession.ownerKey = ownerKey;
  filename = safeFilename;

  if (!fs.existsSync(TRANSFERS_DIR)) {
    try { fs.mkdirSync(TRANSFERS_DIR, { recursive: true }); } catch {}
  }

  // Ensure target file actually exists in transfers/ directory
  const destPath = path.resolve(TRANSFERS_DIR, filename);
  try {
    const candidateApks = [
      path.resolve(__dirname, '../apks/soko-mobile-lite.apk'),
      path.resolve(__dirname, '../apks/soko-desktop.apk'),
      path.resolve(__dirname, '../apks/soko-mobile.apk'),
    ];
    const sourceApk = candidateApks.find((p) => fs.existsSync(p));
    if (sourceApk && !fs.existsSync(destPath)) {
      fs.copyFileSync(sourceApk, destPath);
    } else if (!fs.existsSync(destPath)) {
      fs.writeFileSync(destPath, Buffer.alloc(1024 * 1024, 0));
    }
  } catch (e) {
    console.warn('[Bridge] Error preparing file for transfer:', e.message);
  }

  const stat = fs.existsSync(destPath) ? fs.statSync(destPath) : null;
  const totalBytes = stat ? stat.size : 52000000;
  const initialBytes = Math.min(totalBytes, Math.max(1024, Math.round(totalBytes * 0.15)));
  const stepBytes = Math.max(1024, Math.round(totalBytes * 0.25));

  const transferId = `trans-${Date.now()}`;
  activeTransferSession.id = transferId;
  activeTransferSession.filename = filename;
  activeTransferSession.totalBytes = totalBytes;
  activeTransferSession.bytesTransferred = initialBytes;

  broadcastPacket({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'FILE_OFFER',
    payload: {
      id: transferId,
      filename,
      bytesDownloaded: activeTransferSession.bytesTransferred,
      totalBytes: activeTransferSession.totalBytes,
      speedBytesPerSec: 42000000,
      percentage: Math.round((activeTransferSession.bytesTransferred / activeTransferSession.totalBytes) * 100),
      status: 'active',
    },
  });

  activeTransferSession.timer = setInterval(() => {
    activeTransferSession.bytesTransferred += stepBytes;
    const isDone = activeTransferSession.bytesTransferred >= activeTransferSession.totalBytes;

    broadcastPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: isDone ? 'FILE_COMPLETED' : 'FILE_PROGRESS',
      payload: {
        id: transferId,
        filename,
        bytesDownloaded: isDone ? activeTransferSession.totalBytes : activeTransferSession.bytesTransferred,
        totalBytes: activeTransferSession.totalBytes,
        speedBytesPerSec: isDone ? 0 : 42000000,
        percentage: isDone ? 100 : Math.round((activeTransferSession.bytesTransferred / activeTransferSession.totalBytes) * 100),
        status: isDone ? 'completed' : 'active',
      },
    });

    if (isDone) {
      clearInterval(activeTransferSession.timer);
      activeTransferSession.timer = null;
      activeTransferSession.id = null;
      activeTransferSession.filename = null;
      activeTransferSession.bytesTransferred = 0;
      console.log(`[Bridge Transfer] Completed transfer: ${filename} (${(totalBytes / 1048576).toFixed(2)} MB)`);
    }
  }, 450);
  return true;
}

// WebSocket framing and upgrade policy (Step 07: ws@8.23.4 + TRANSPORT_THREAT_MODEL limits)
const MAX_WS_PAYLOAD_BYTES = 256 * 1024;
const MAX_WS_CLIENTS = 16;
const MAX_PENDING_WS_UPGRADES = 8;
const MAX_WS_PER_NON_LOOPBACK_IP = 4;
const MAX_WS_PENDING_AUTO_PONGS = 16;
const MAX_WS_BUFFERED_BYTES = 1024 * 1024;
const WS_HANDSHAKE_TIMEOUT_MS = 5000;
const WS_HEARTBEAT_INTERVAL_MS = 30000;
const WS_IDLE_TIMEOUT_MS = 60000;

let sharedWss = null;
let wsHeartbeatTimer = null;
let pendingWsUpgrades = 0;
const pendingWsByIp = new Map();

function isLoopbackIp(addr) {
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

function getNormalizedSocketIp(addr) {
  const norm = normalizeIp(addr || '');
  return norm || 'unknown';
}

function countActiveWsForIp(ip) {
  let count = 0;
  for (const client of activeClients) {
    if (getNormalizedSocketIp(client.remoteAddress) === ip) count++;
  }
  return count;
}

function writeUpgradeRejection(socket, statusCode, reason) {
  const safeReason = statusCode === 400 ? 'Bad Request'
    : statusCode === 403 ? 'Forbidden'
    : statusCode === 429 ? 'Too Many Requests'
    : statusCode === 503 ? 'Service Unavailable'
    : 'Error';
  const body = JSON.stringify({ error: reason, code: statusCode });
  const response = [
    `HTTP/1.1 ${statusCode} ${safeReason}`,
    'Content-Type: application/json',
    'Connection: close',
    `Content-Length: ${Buffer.byteLength(body)}`,
    '',
    body,
  ].join('\r\n');
  try {
    if (!socket.destroyed) {
      const destroyTimer = setTimeout(() => {
        if (!socket.destroyed) socket.destroy();
      }, 1000);
      if (typeof destroyTimer.unref === 'function') destroyTimer.unref();
      socket.once('finish', () => {
        clearTimeout(destroyTimer);
        if (!socket.destroyed) socket.destroy();
      });
      socket.end(response);
    }
  } catch (_) {
    try {
      if (!socket.destroyed) socket.destroy();
    } catch (_) {}
  }
}

function isSocketOpen(socket) {
  if (!socket || socket.destroyed || socket.closed) return false;
  return (
    (typeof WebSocket !== 'undefined' && socket.readyState === WebSocket.OPEN) ||
    socket.readyState === 1 ||
    socket.readyState === 'open'
  );
}

function cleanupWsClient(ws, logDisconnect = false) {
  if (!ws || ws._sokoCleaned) return;
  ws._sokoCleaned = true;
  if (ws._replayId !== undefined) {
    ephemeralReplayGuard.resetDevice(`sock:${ws._replayId}`);
  }
  removeStreamSubscriber(null, ws);
  activeClients.delete(ws);
  if (logDisconnect) {
    console.log(`[Bridge WS] Client disconnected. Total active: ${activeClients.size}`);
  }
  const remainingAuthorized = Array.from(activeClients).some((c) => !c.isLocalDesktop && c.isAuthorized);
  if (!remainingAuthorized) {
    pairedDevice = null;
  }
  broadcastDiscoveredDevices();
}

function sendSerializedWsFrame(client, payloadStr) {
  if (!isSocketOpen(client)) return false;
  if (typeof client.bufferedAmount === 'number' && client.bufferedAmount > MAX_WS_BUFFERED_BYTES) {
    console.warn('[Bridge WS] Closing slow consumer exceeding bufferedAmount limit');
    try {
      if (typeof client.terminate === 'function') client.terminate();
      else if (typeof client.destroy === 'function') client.destroy();
    } catch (_) {}
    cleanupWsClient(client, false);
    return false;
  }
  try {
    if (typeof client.send === 'function') {
      client.send(payloadStr);
      return true;
    }
    return false;
  } catch (_) {
    cleanupWsClient(client, false);
    return false;
  }
}

// Send WS packet to single socket
function sendWsPacket(socket, packet) {
  if (!isSocketOpen(socket)) return;
  const payloadStr = JSON.stringify(packet);
  sendSerializedWsFrame(socket, payloadStr);
}

// Broadcast packet to all clients (optionally excluding sender), enforcing owner-only & per-device scopes (Step 11/12)
function isClientAllowedBroadcast(client, packet) {
  if (!client) return false;
  if (client.isLocalDesktop) return true;
  const type = packet.packetType || '';
  // Never broadcast active pairing PINs, pending pair PIN payloads, or host git events to remote sockets
  if (type === 'PIN_UPDATED' || type === 'PAIR_REQUEST_PENDING' || type === 'GIT_ACTIVITY_EVENT') {
    return false;
  }
  const isPrivate = /^(AGENT_|TOKEN_STATS_|CLI_|FILE_|AUDIO_|MUSIC_NOW_PLAYING$|NOTIFICATION_POST$)/.test(type);
  if (!isPrivate) return true;
  if (!client.isAuthorized || !client.deviceId) return false;
  if (type.startsWith('AGENT_')) {
    return trustStore.hasScope(client.deviceId, 'agent.read');
  }
  if (type.startsWith('CLI_')) {
    return remoteFeatures.remoteCliEnabled === true && trustStore.hasScope(client.deviceId, 'cli.read');
  }
  if (type.startsWith('TOKEN_STATS_')) {
    return trustStore.hasScope(client.deviceId, 'telemetry.read');
  }
  if (type.startsWith('FILE_')) {
    return trustStore.hasScope(client.deviceId, 'files.read');
  }
  if (type.startsWith('AUDIO_') || type === 'MUSIC_NOW_PLAYING') {
    return trustStore.hasScope(client.deviceId, 'audio.read');
  }
  if (type === 'NOTIFICATION_POST') {
    if (packet.payload && packet.payload.packageName === 'com.soko.cli') {
      return remoteFeatures.remoteCliEnabled === true && trustStore.hasScope(client.deviceId, 'cli.read');
    }
    return trustStore.hasScope(client.deviceId, 'device.read');
  }
  return false;
}

function broadcastPacket(packet, senderSocket = null) {
  const payloadStr = JSON.stringify(packet);

  for (const client of Array.from(activeClients)) {
    if (client !== senderSocket && isSocketOpen(client) && isClientAllowedBroadcast(client, packet)) {
      sendSerializedWsFrame(client, payloadStr);
    }
  }
}

// Helper to broadcast current discovered devices and status to all connected clients
function broadcastDiscoveredDevices() {
  const remainingDiscovered = getDiscoveredUnpairedDevices();
  broadcastPacket({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'BRIDGE_STATUS',
    payload: {
      status: 'online',
      service: 'Soko Connection Bridge',
      version: appVersion,
      activeClients: activeClients.size,
      localIps: getLocalIps(),
      port: PORT,
      pairedDevice: pairedDevice && pairedDevice.isAuthorized ? pairedDevice : null,
      discoveredDevice: remainingDiscovered[0] || null,
      discoveredDevices: remainingDiscovered,
      certFingerprint: tlsEngine.getFingerprint(),
      tlsEnabled: true,
    },
  });

  broadcastPacket({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'DISCOVERED_DEVICE',
    payload: {
      device: remainingDiscovered[0] || null,
      devices: remainingDiscovered,
    },
  });
}

function getSharedWebSocketServer() {
  if (sharedWss) return sharedWss;

  sharedWss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_WS_PAYLOAD_BYTES,
    perMessageDeflate: false,
    skipUTF8Validation: false,
    maxPendingAutoPongs: MAX_WS_PENDING_AUTO_PONGS,
    clientTracking: false,
  });

  sharedWss.on('error', (err) => {
    console.warn(`[Bridge WS] Server error: ${err && err.message ? err.message : err}`);
  });

  if (!wsHeartbeatTimer) {
    wsHeartbeatTimer = setInterval(() => {
      const now = Date.now();
      for (const ws of Array.from(activeClients)) {
        if (!isSocketOpen(ws)) {
          cleanupWsClient(ws, false);
          continue;
        }
        if (ws.isAlive === false || (ws.lastSeen && now - ws.lastSeen > WS_IDLE_TIMEOUT_MS)) {
          try {
            if (typeof ws.terminate === 'function') ws.terminate();
            else if (typeof ws.destroy === 'function') ws.destroy();
          } catch (_) {}
          cleanupWsClient(ws, true);
          continue;
        }
        if (typeof ws.ping === 'function') {
          ws.isAlive = false;
          try {
            ws.ping();
          } catch (_) {
            cleanupWsClient(ws, false);
          }
        }
      }
    }, WS_HEARTBEAT_INTERVAL_MS);
    if (typeof wsHeartbeatTimer.unref === 'function') wsHeartbeatTimer.unref();
  }

  return sharedWss;
}

// Maintained RFC 6455 WebSocket server with strict pre-upgrade admission (Step 07)
function createWebSocketServer(server, scheme = 'http') {
  const wss = getSharedWebSocketServer();

  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {});

    const rawRemoteAddr = socket.remoteAddress || '';
    const normRemoteIp = getNormalizedSocketIp(rawRemoteAddr);
    const boundPort = (req.socket && req.socket.localPort) || PORT;

    // 1. Require RFC 6455 version 13 (blocks legacy draft Sec-WebSocket-Origin mismatch)
    if (req.headers['sec-websocket-version'] !== '13') {
      writeUpgradeRejection(socket, 400, 'Bad Request: Unsupported WebSocket version');
      return;
    }

    // 2. Strict Host & Origin validation (including duplicate-header detection via rawHeaders).
    // Note: x-simulate-remote-ip never bypasses Host/Origin validation or connection limits.
    const upgradePolicy = corsHardener.validateUpgradeRequest(req, {
      scheme: scheme === 'https' || (req.socket && req.socket.encrypted) ? 'https' : 'http',
      boundPort,
      loopbackOnly: true,
      allowDevOrigins: process.env.SOKO_ALLOW_DEV_ORIGINS === '1',
      allowElectronFileOrigin: process.env.SOKO_ALLOW_ELECTRON_FILE_ORIGIN !== '0',
    });
    if (!upgradePolicy.allowed) {
      writeUpgradeRejection(socket, upgradePolicy.status || 403, upgradePolicy.reason || 'Upgrade rejected');
      return;
    }

    // 3. Guard against already-closed sockets before reserving a pending slot
    if (socket.destroyed || !socket.readable || !socket.writable) {
      return;
    }

    // 4. Bounded global, pending, and non-loopback per-IP admission before upgrade
    if (pendingWsUpgrades >= MAX_PENDING_WS_UPGRADES || activeClients.size + pendingWsUpgrades >= MAX_WS_CLIENTS) {
      writeUpgradeRejection(socket, 503, 'Service Unavailable: WebSocket connection limit reached');
      return;
    }
    const isRealLoopback = isLoopbackIp(rawRemoteAddr);
    const ipPending = pendingWsByIp.get(normRemoteIp) || 0;
    if (!isRealLoopback && countActiveWsForIp(normRemoteIp) + ipPending >= MAX_WS_PER_NON_LOOPBACK_IP) {
      writeUpgradeRejection(socket, 429, 'Too Many Requests: Per-client WebSocket limit reached');
      return;
    }

    pendingWsUpgrades++;
    pendingWsByIp.set(normRemoteIp, ipPending + 1);
    let upgradeSettled = false;

    const releasePending = () => {
      if (upgradeSettled) return;
      upgradeSettled = true;
      clearTimeout(handshakeTimer);
      pendingWsUpgrades = Math.max(0, pendingWsUpgrades - 1);
      const cur = pendingWsByIp.get(normRemoteIp) || 0;
      if (cur <= 1) pendingWsByIp.delete(normRemoteIp);
      else pendingWsByIp.set(normRemoteIp, cur - 1);
      socket.removeListener('close', releasePending);
    };

    const handshakeTimer = setTimeout(() => {
      releasePending();
      if (!socket.destroyed) socket.destroy();
    }, WS_HANDSHAKE_TIMEOUT_MS);
    if (typeof handshakeTimer.unref === 'function') handshakeTimer.unref();

    socket.once('close', releasePending);

    try {
      wss.handleUpgrade(req, socket, head, (ws) => {
        releasePending();

        // Re-check global limit defensively in case of synchronous race
        if (activeClients.size >= MAX_WS_CLIENTS) {
          ws.on('error', () => {});
          try { ws.close(1013, 'Connection limit reached'); } catch (_) {}
          const killTimer = setTimeout(() => {
            try { ws.terminate(); } catch (_) {}
          }, 1000);
          if (typeof killTimer.unref === 'function') killTimer.unref();
          ws.once('close', () => clearTimeout(killTimer));
          return;
        }

        const simRemote = req.headers['x-simulate-remote-ip'];
        ws.remoteAddress = rawRemoteAddr;
        ws.encrypted = scheme === 'https' || Boolean(req.socket && req.socket.encrypted);
        ws.isLocalDesktop = Boolean(isRealLoopback && !simRemote);
        ws.isAuthorized = ws.isLocalDesktop;
        ws.deviceId = null;
        ws.deviceName = null;
        ws.deviceModel = null;
        ws.isSokoMobile = false;
        if (simRemote) {
          ws.simulatedRemoteIp = simRemote;
        }
        ws.connectedAt = Date.now();
        ws.lastSeen = Date.now();
        ws.isAlive = true;
        ws._replayId = ++nextReplaySocketId;

        ws.on('pong', () => {
          ws.isAlive = true;
          ws.lastSeen = Date.now();
        });

        ws.on('message', (data, isBinary) => {
          ws.isAlive = true;
          ws.lastSeen = Date.now();
          if (isBinary) {
            try { ws.close(1003, 'Text frames only'); } catch (_) {}
            return;
          }
          const messageStr = Buffer.isBuffer(data) ? data.toString('utf8') : String(data);
          handleWsMessage(ws, messageStr);
        });

        ws.on('close', () => cleanupWsClient(ws, true));
        ws.on('error', () => cleanupWsClient(ws, false));

        activeClients.add(ws);
        console.log(`[Bridge WS] Client connected from ${ws.remoteAddress} (local: ${ws.isLocalDesktop}, simRemote: ${Boolean(simRemote)}). Total active: ${activeClients.size}`);

        const discovered = getDiscoveredUnpairedDevices();

        // Send Welcome / Handshake packet
        sendWsPacket(ws, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'BRIDGE_STATUS',
          payload: {
            status: 'online',
            service: 'Soko Connection Bridge',
            version: appVersion,
            activeClients: activeClients.size,
            localIps: getLocalIps(),
            port: PORT,
            sasPin: ws.isLocalDesktop ? activeSasPin : undefined,
            requiresPairing: !ws.isAuthorized,
            pairedDevice: pairedDevice && pairedDevice.isAuthorized ? pairedDevice : null,
            discoveredDevice: discovered[0] || null,
            discoveredDevices: discovered,
            certFingerprint: tlsEngine.getFingerprint(),
            tlsEnabled: true,
          },
        });

        // Agent telemetry contains task text; only paired clients may receive it.
        if (ws.isAuthorized) {
          const initialActivity = currentAgentActivity || checkActiveAgentActivity();
          sendWsPacket(ws, {
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'AGENT_ACTIVITY_STATUS',
            payload: initialActivity,
          });
        }

        // Notify other clients (e.g. desktop) about active client count & discovered devices
        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'BRIDGE_STATUS',
          payload: {
            status: 'online',
            service: 'Soko Connection Bridge',
            version: appVersion,
            activeClients: activeClients.size,
            localIps: getLocalIps(),
            port: PORT,
            pairedDevice: pairedDevice && pairedDevice.isAuthorized ? pairedDevice : null,
            discoveredDevice: discovered[0] || null,
            discoveredDevices: discovered,
            certFingerprint: tlsEngine.getFingerprint(),
            tlsEnabled: true,
          },
        }, ws);
      });
    } catch (_) {
      releasePending();
      if (!socket.destroyed) socket.destroy();
    }
  });
}

function handleWsMessage(socket, messageStr) {
  try {
    let packet = JSON.parse(messageStr);
    // Local trust flags — NEVER read from client-supplied JSON (prevents _replayChecked / encrypted spoofing)
    let replayChecked = false;
    let isEncryptedEnvelope = false;

    // End-to-End Encryption Layer: Decrypt ENCRYPTED_PACKET only for the authenticated socket's own device.
    // Step 08: Never fall back to packet.deviceId or global pairedDevice.id, and share replay state per device+epoch
    // so reconnecting cannot reset replay protection.
    if (packet.packetType === 'ENCRYPTED_PACKET' || packet.packet_type === 'ENCRYPTED_PACKET') {
      if (!socket.isAuthorized || !socket.deviceId || !socket.token) {
        console.warn('[Security Alert] Rejected ENCRYPTED_PACKET from unauthenticated socket');
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { error: 'DECRYPTION_FAILED', message: 'Authenticated paired session required for ENCRYPTED_PACKET' },
        });
        return;
      }

      const devRecord = trustedDevices.get(socket.deviceId);
      const tokenValidation = tokenManager.validateToken(socket.token);
      if (!devRecord || !devRecord.sessionKey || typeof devRecord.token !== 'string' || !safeEqualStrings(devRecord.token, socket.token) || tokenValidation.expired) {
        console.warn('[Security Alert] Rejected ENCRYPTED_PACKET: session key missing or token invalidated/expired');
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { error: 'DECRYPTION_FAILED', message: 'Invalid or expired encrypted session' },
        });
        return;
      }

      const scope = getSessionReplayScope(devRecord);
      const epoch = Number.isSafeInteger(devRecord.replayEpoch) && devRecord.replayEpoch > 0 ? devRecord.replayEpoch : 1;
      try {
        if (
          !socket.envelopeCipher ||
          socket.cipherSessionKey !== devRecord.sessionKey ||
          socket.cipherEpoch !== epoch
        ) {
          socket.envelopeCipher = new EnvelopeCipher(devRecord.sessionKey, {
            replayGuard: encryptedReplayGuard,
            deviceId: `enc:${scope}`,
          });
          socket.cipherSessionKey = devRecord.sessionKey;
          socket.cipherEpoch = epoch;
        }
        const decrypted = socket.envelopeCipher.decrypt(packet);
        const envelopePayload = decrypted.payload;
        const payloadType = envelopePayload && typeof envelopePayload === 'object' && !Array.isArray(envelopePayload)
          ? (envelopePayload.type || envelopePayload.packetType)
          : null;
        const outerMetaKeys = new Set(['type', 'packetType', 'payload', 'token', 'deviceId', 'magic', 'version', 'packetId', 'timestamp', 'encrypted']);
        const shouldUnwrap = Boolean(
          envelopePayload &&
          typeof envelopePayload === 'object' &&
          !Array.isArray(envelopePayload) &&
          payloadType &&
          (!decrypted.innerType || decrypted.innerType === payloadType) &&
          envelopePayload.payload &&
          typeof envelopePayload.payload === 'object' &&
          !Array.isArray(envelopePayload.payload) &&
          Object.keys(envelopePayload).every((k) => outerMetaKeys.has(k))
        );
        const unwrappedPayload = shouldUnwrap ? envelopePayload.payload : envelopePayload;
        packet = {
          magic: packet.magic || 'SK',
          version: packet.version || 1,
          packetId: decrypted.packetId,
          timestamp: decrypted.timestamp,
          packetType: decrypted.innerType || payloadType || 'DECRYPTED_PAYLOAD',
          payload: unwrappedPayload,
          token: socket.token,
          deviceId: socket.deviceId,
          encrypted: true,
        };
        replayChecked = true;
        isEncryptedEnvelope = true;
      } catch (decErr) {
        console.warn(`[Security Alert] Decryption failed for incoming ENCRYPTED_PACKET: ${decErr.message}`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { error: 'DECRYPTION_FAILED', message: decErr.message },
        });
        return;
      }
    }

    if (packet && (packet.packetType === 'COMPANION_ANNOUNCE' || packet.type === 'COMPANION_ANNOUNCE' || packet.packet_type === 'COMPANION_ANNOUNCE')) {
      if (!packet.magic) packet.magic = 'SK';
      if (!packet.version) packet.version = 1;
      if (!packet.packetType) packet.packetType = 'COMPANION_ANNOUNCE';
      if (!packet.timestamp) packet.timestamp = Date.now();
      if (!packet.packetId) packet.packetId = Date.now();
    }

    // Security Gate: Check framing, magic bytes, clock drift, and safe packetId
    const sec = validateInboundPacket(packet);
    if (!sec.valid) {
      console.warn(`[Security Alert] Inbound WebSocket packet rejected: ${sec.reason}`);
      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'SECURITY_ALERT',
        payload: { error: sec.reason },
      });
      return;
    }

    // Step 08: Isolated per-principal/device+epoch replay protection for unencrypted packets
    const REPLAY_EXEMPT_TYPES = new Set([
      'HEARTBEAT_PING',
      'COMPANION_ANNOUNCE',
      'COMPANION_DISCONNECT',
      'DISCONNECT',
    ]);
    if (!replayChecked && !REPLAY_EXEMPT_TYPES.has(packet.packetType)) {
      if (!Number.isSafeInteger(packet.packetId) || packet.packetId < 0) {
        console.warn(`[Security Alert] Missing or invalid packetId for non-exempt ${packet.packetType}`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { error: 'INVALID_PACKET_ID' },
        });
        return;
      }
      if (typeof packet.timestamp !== 'number' || !Number.isFinite(packet.timestamp) || packet.timestamp <= 0) {
        console.warn(`[Security Alert] Missing or invalid timestamp for non-exempt ${packet.packetType}`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { error: 'INVALID_TIMESTAMP' },
        });
        return;
      }

      const effectiveTimestamp = packet.timestamp;
      const pktToken = packet.token || (packet.payload && packet.payload.token);
      const pktDeviceId = packet.deviceId || (packet.payload && packet.payload.deviceId);
      let guard = null;
      let replayKey = null;

      if (socket.isAuthorized && socket.deviceId && socket.token) {
        const authDev = trustedDevices.get(socket.deviceId);
        if (authDev && typeof authDev.token === 'string' && safeEqualStrings(authDev.token, socket.token) && !tokenManager.validateToken(socket.token).expired) {
          guard = authenticatedPlainReplayGuard;
          replayKey = `plain:${getSessionReplayScope(authDev)}`;
        }
      } else if (!socket.isAuthorized && pktToken) {
        const matched = findValidTrustedDevice(pktToken, pktDeviceId);
        if (matched) {
          guard = authenticatedPlainReplayGuard;
          replayKey = `plain:${getSessionReplayScope(matched.device)}`;
        }
      }

      if (!guard && !socket.isLocalDesktop) {
        guard = ephemeralReplayGuard;
        replayKey = `sock:${socket._replayId || 0}`;
      }

      if (guard && replayKey) {
        const replayResult = guard.checkAndRecord(replayKey, packet.packetId, effectiveTimestamp);
        if (!replayResult.valid) {
          console.warn(`[Security Alert] Replay rejected (${replayResult.reason}) for ${packet.packetType}`);
          sendWsPacket(socket, {
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'SECURITY_ALERT',
            payload: { error: replayResult.reason },
          });
          return;
        }
      }
    }

    // Update socket activity timestamp
    socket.lastSeen = Date.now();

    // Handle COMPANION_ANNOUNCE: when a mobile device connects and announces itself
    if (
      packet.packetType === 'COMPANION_ANNOUNCE' ||
      packet.packet_type === 'COMPANION_ANNOUNCE' ||
      packet.type === 'COMPANION_ANNOUNCE'
    ) {
      const payload = packet.payload || packet;
      const rawDeviceId = payload.deviceId || packet.deviceId || socket.deviceId || `dev-${Date.now()}`;
      const rawDeviceName = payload.deviceName || packet.deviceName || payload.name || 'Mobile Companion';
      const cleanDeviceName = sanitizeDeviceName(rawDeviceName);
      const rawModel = payload.model || payload.deviceModel || packet.model || 'Soko Mobile Companion';

      socket.isSokoMobile = true;
      socket.deviceId = rawDeviceId;
      socket.deviceName = cleanDeviceName;
      socket.deviceModel = rawModel;
      socket.announcedAt = Date.now();
      socket.lastSeen = Date.now();

      // Security: COMPANION_ANNOUNCE ONLY registers discovery metadata for pairing.
      // It MUST NOT authorize the socket (socket.isAuthorized remains false until SAS PIN verification!).
      if (!socket.isAuthorized) {
        socket.isAuthorized = false;
      } else if (pairedDevice && pairedDevice.id === socket.deviceId) {
        pairedDevice.name = cleanDeviceName;
      }

      console.log(`[Bridge WS] COMPANION_ANNOUNCE registered: "${cleanDeviceName}" (${rawDeviceId}, model: ${rawModel}, authorized: ${socket.isAuthorized})`);

      broadcastDiscoveredDevices();

      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'ANNOUNCE_ACK',
        payload: {
          registered: true,
          deviceId: socket.deviceId,
          deviceName: socket.deviceName,
          requiresPairing: !socket.isAuthorized,
        },
      });

      return;
    }

    // Handle COMPANION_DISCONNECT / DISCONNECT: graceful teardown from mobile
    if (packet.packetType === 'COMPANION_DISCONNECT' || packet.packetType === 'DISCONNECT') {
      socket.isSokoMobile = false;
      cleanupWsClient(socket, true);
      try {
        if (typeof socket.terminate === 'function') socket.terminate();
        else if (typeof socket.destroy === 'function') socket.destroy();
      } catch (_) {}
      return;
    }

    // Auto-authorize socket if packet presents a valid Bearer token matching trustedDevices
    const presentedToken = packet.token || (packet.payload && packet.payload.token);
    const presentedDeviceId = packet.deviceId || (packet.payload && packet.payload.deviceId);
    if (!socket.isAuthorized && presentedToken) {
      let matchedDev = null;
      let matchedId = presentedDeviceId;
      if (presentedDeviceId && trustedDevices.has(presentedDeviceId)) {
        const candidate = trustedDevices.get(presentedDeviceId);
        if (candidate && typeof candidate.token === 'string' && safeEqualStrings(candidate.token, presentedToken)) {
          matchedDev = candidate;
        }
      }
      if (!matchedDev) {
        for (const [id, dev] of trustedDevices.entries()) {
          if (dev && typeof dev.token === 'string' && safeEqualStrings(dev.token, presentedToken)) {
            matchedDev = dev;
            matchedId = id;
          }
        }
      }
      if (matchedDev) {
        // Enforce 30-day TTL: check if token expired
        const validation = tokenManager.validateToken(presentedToken);
        if (validation.expired) {
          console.warn(`[Security Alert] Presented token for device ${matchedId} has expired (> 30 days old). Rejecting auto-auth.`);
          matchedDev = null;
        }
      }
      if (matchedDev) {
        socket.isAuthorized = true;
        socket.deviceId = matchedId;
        socket.deviceName = matchedDev.name;
        socket.token = presentedToken;
        if (!pairedDevice) {
          pairedDevice = {
            id: matchedId,
            name: matchedDev.name || 'Mobile Phone',
            model: matchedDev.model || 'Mobile Companion',
            rssi: packet.payload?.rssi || -48,
            pingMs: 10,
            transport: 'dual',
            batteryLevel: packet.payload?.batteryLevel || 95,
            lastSeen: Date.now(),
            isAuthorized: true,
          };
        } else {
          pairedDevice.isAuthorized = true;
          pairedDevice.lastSeen = Date.now();
        }
        console.log(`[Security] Socket automatically authorized via valid bearer token for device: ${matchedId}`);
      }
    }
    
    // Heartbeat ping/pong response
    if (packet.packetType === 'HEARTBEAT_PING') {
      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'HEARTBEAT_PONG',
        payload: {
          timestamp: packet.payload?.timestamp || Date.now(),
          serverTime: Date.now(),
        },
      });
      return;
    }

    // Pair request from phone (SAS PIN authorization check)
    if (packet.packetType === 'PAIR_REQUEST') {
      const deviceId = packet.payload?.deviceId || `dev-${Date.now()}`;
      const token = packet.payload?.token;

      // Rate limit defense check on socket remote IP
      const rateCheck = rateLimiter.checkLimit(socket.remoteAddress);
      if (!rateCheck.allowed) {
        console.warn(`[Security Alert] Blocked rate-limited pair request from ${socket.remoteAddress} (retryAfter: ${rateCheck.retryAfter}s)`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'PAIR_REJECT',
          payload: {
            status: 'rejected',
            error: rateCheck.reason,
            retryAfter: rateCheck.retryAfter,
            message: rateCheck.reason === 'IP_BLOCKED'
              ? `IP temporarily blocked due to excessive failed PIN attempts. Retry in ${rateCheck.retryAfter}s.`
              : `Too many failed attempts. Rate limited. Retry in ${rateCheck.retryAfter}s.`,
          },
        });
        return;
      }

      // Check if already in persistent trusted devices
      let trusted = token && deviceId ? trustedDevices.get(deviceId) : null;
      let matchedDevId = deviceId;
      if (token && (!trusted || typeof trusted.token !== 'string' || !safeEqualStrings(trusted.token, token))) {
        for (const [id, dev] of trustedDevices.entries()) {
          if (dev && typeof dev.token === 'string' && safeEqualStrings(dev.token, token)) {
            matchedDevId = id;
            trusted = dev;
          }
        }
      }

      if (token && trusted && typeof trusted.token === 'string' && safeEqualStrings(trusted.token, token)) {
        const tokenValidation = tokenManager.validateToken(token);
        if (tokenValidation.expired) {
          console.warn(`[Security Alert] Reconnect attempt with expired token from ${socket.remoteAddress}`);
          sendWsPacket(socket, {
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'PAIR_REJECT',
            payload: {
              status: 'rejected',
              error: 'SESSION_EXPIRED',
              message: 'Bearer token expired (> 30 days old). Please enter the 6-digit PIN displayed on your Desktop screen to re-pair.',
            },
          });
          return;
        }

        socket.isAuthorized = true;
        socket.deviceId = matchedDevId;
        socket.token = token;
        socket.deviceName = trusted.name || packet.payload?.deviceName;
        if (!pairedDevice) {
          pairedDevice = {
            id: matchedDevId,
            name: packet.payload?.deviceName || trusted.name || 'Mobile Phone',
            model: packet.payload?.model || 'Mobile Companion',
            rssi: -52,
            pingMs: 8,
            transport: 'dual',
            batteryLevel: packet.payload?.batteryLevel || 100,
            lastSeen: Date.now(),
            isAuthorized: true,
          };
        } else {
          if (packet.payload?.deviceName) pairedDevice.name = packet.payload.deviceName;
          if (packet.payload?.model) pairedDevice.model = packet.payload.model;
          if (packet.payload?.batteryLevel) pairedDevice.batteryLevel = packet.payload.batteryLevel;
          if (packet.payload?.rssi) pairedDevice.rssi = packet.payload.rssi;
          pairedDevice.lastSeen = Date.now();
          pairedDevice.isAuthorized = true;
        }

        console.log(`[Security] Recognized trusted companion: ${pairedDevice.name} (${matchedDevId})`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'PAIR_CONFIRM',
          payload: {
            status: 'authorized',
            paired: true,
            token,
            refreshToken: trusted.refreshToken,
            sessionKey: trusted.sessionKey,
            expiresAt: trusted.expiresAt,
            certFingerprint: tlsEngine.getFingerprint(),
            deviceId: matchedDevId,
            isAuthorized: true,
          },
        });

        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'BRIDGE_STATUS',
          payload: {
            status: 'online',
            pairedDevice,
            requiresPairing: false,
            certFingerprint: tlsEngine.getFingerprint(),
            tlsEnabled: true,
          },
        });
        return;
      }

      // If a token was supplied but not found in trustedDevices, session has expired / was reset
      if (token && (!trusted || typeof trusted.token !== 'string' || !safeEqualStrings(trusted.token, token))) {
        console.warn(`[Security Alert] Reconnect attempt with unrecognized token from ${socket.remoteAddress}`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'PAIR_REJECT',
          payload: {
            status: 'rejected',
            error: 'SESSION_EXPIRED',
            message: 'Pairing session expired or desktop was reinstalled. Please enter the 6-digit PIN displayed on your Desktop screen to re-pair.',
          },
        });
        return;
      }

      // New device: must provide matching active PIN (constant-time comparison)
      const enteredPin = String(packet.payload?.pin || '').replace(/\s+/g, '');
      const expectedPin = activeSasPin.replace(/\s+/g, '');

      if (!enteredPin || !safeEqualStrings(enteredPin, expectedPin)) {
        const failResult = rateLimiter.recordFailure(socket.remoteAddress);
        console.warn(`[Security Alert] Unauthorized pair attempt from ${socket.remoteAddress}. Entered: "${enteredPin}", Expected: "${expectedPin}" (Attempts: ${failResult.attempts})`);

        if (failResult.shouldRegeneratePin) {
          activeSasPin = generateRandomPin();
          console.log(`[Security] Active SAS Pairing PIN automatically regenerated: ${activeSasPin}`);
          broadcastPacket({
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'PIN_UPDATED',
            payload: { pin: activeSasPin },
          });
        }

        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'PAIR_REJECT',
          payload: {
            status: 'rejected',
            error: 'PIN_MISMATCH',
            message: 'PIN mismatch. Please enter the 6-digit PIN displayed on your Desktop Dynamic Island.',
            attempts: failResult.attempts,
            retryAfter: failResult.retryAfter,
          },
        });
        return;
      }

      // Valid PIN matches! Clear failure counters and generate fresh token pair
      rateLimiter.recordSuccess(socket.remoteAddress);
      const tokenPair = tokenManager.createTokenPair();
      const sessionKey = crypto.randomBytes(32).toString('hex');
      const pendingInfo = {
        socket,
        deviceId,
        deviceName: packet.payload?.deviceName || 'Mobile Companion (Android)',
        model: packet.payload?.model || 'Android Phone',
        pin: packet.payload?.pin || activeSasPin,
        token: tokenPair.token,
        refreshToken: tokenPair.refreshToken,
        sessionKey,
        expiresAt: tokenPair.expiresAt,
        timestamp: Date.now(),
        ip: socket.remoteAddress,
      };

      pendingPairRequests.set(deviceId, pendingInfo);
      console.log(`[Security] PIN verified for ${pendingInfo.deviceName}. Awaiting human approval on desktop HUD...`);

      // Dispatch approval card to desktop Dynamic Island
      broadcastPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'PAIR_REQUEST_PENDING',
        payload: {
          deviceId,
          deviceName: pendingInfo.deviceName,
          model: pendingInfo.model,
          pin: pendingInfo.pin,
          ip: socket.remoteAddress,
          verified: true,
        },
      });
      return;
    }

    // Desktop approval decision (Step 11: owner-only)
    if (packet.packetType === 'PAIR_DECISION') {
      if (!socket.isLocalDesktop) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'OWNER_ONLY', action: 'PAIR_DECISION', error: 'Only the desktop owner can approve or deny pairing requests.' },
        });
        return;
      }
      const { deviceId, approved } = packet.payload || {};
      let pending = pendingPairRequests.get(deviceId);
      if (!pending && pendingPairRequests.size === 1) {
        pending = Array.from(pendingPairRequests.values())[0];
      }
      if (pending) {
        pendingPairRequests.delete(pending.deviceId);
        if (deviceId && deviceId !== pending.deviceId) {
          pendingPairRequests.delete(deviceId);
        }
        if (approved) {
          const normPendingIp = normalizeIp(pending.ip);
          const matchedSockets = new Set();
          if (pending.socket && isSocketOpen(pending.socket)) {
            matchedSockets.add(pending.socket);
          }
          // Only match the socket that actually submitted this pairing request (proven PIN possession),
          // or an already-authorized socket belonging to the exact same deviceId.
          // Never match unauthenticated sockets by self-claimed deviceId, IP, or sole-client fallback.
          for (const client of activeClients) {
            if (!client.isLocalDesktop && client.isAuthorized && client.deviceId && client.deviceId === pending.deviceId) {
              matchedSockets.add(client);
            }
          }

          for (const compSocket of matchedSockets) {
            compSocket.isAuthorized = true;
            compSocket.deviceId = pending.deviceId;
            compSocket.deviceName = pending.deviceName;
            compSocket.token = pending.token;
          }

          const prevPrimary = trustedDevices.get(pending.deviceId);
          const prevAlias = deviceId && deviceId !== pending.deviceId ? trustedDevices.get(deviceId) : null;
          if (prevPrimary) resetDeviceReplayState(prevPrimary);
          if (prevAlias) resetDeviceReplayState(prevAlias);
          const nextEpoch = Math.max(prevPrimary?.replayEpoch || 0, prevAlias?.replayEpoch || 0) + 1;
          const nextSessionKey = pending.sessionKey || crypto.randomBytes(32).toString('hex');

          trustedDevices.set(pending.deviceId, {
            name: pending.deviceName,
            model: pending.model,
            token: pending.token,
            refreshToken: pending.refreshToken,
            sessionKey: nextSessionKey,
            replayEpoch: nextEpoch,
            expiresAt: pending.expiresAt,
            pairedAt: Date.now(),
          });
          if (deviceId && deviceId !== pending.deviceId) {
            trustedDevices.set(deviceId, {
              name: pending.deviceName,
              model: pending.model,
              token: pending.token,
              refreshToken: pending.refreshToken,
              sessionKey: nextSessionKey,
              replayEpoch: nextEpoch,
              expiresAt: pending.expiresAt,
              pairedAt: Date.now(),
            });
          }
          for (const compSocket of matchedSockets) {
            compSocket.envelopeCipher = null;
            compSocket.cipherSessionKey = null;
            compSocket.cipherEpoch = null;
          }
          saveTrustStore(trustedDevices);

          pairedDevice = {
            id: pending.deviceId,
            name: pending.deviceName,
            model: pending.model,
            rssi: -50,
            pingMs: 12,
            transport: 'dual',
            batteryLevel: 98,
            lastSeen: Date.now(),
            isAuthorized: true,
            ipAddress: pending.ip,
          };

          console.log(`[Security] Device APPROVED by desktop user: ${pending.deviceName} (${pending.deviceId})`);

          // Confirm to all matched companion sockets
          for (const compSocket of matchedSockets) {
            sendWsPacket(compSocket, {
              magic: 'SK',
              version: 1,
              packetId: Date.now(),
              timestamp: Date.now(),
              packetType: 'PAIR_CONFIRM',
              payload: {
                status: 'authorized',
                paired: true,
                token: pending.token,
                refreshToken: pending.refreshToken,
                sessionKey: nextSessionKey,
                expiresAt: pending.expiresAt,
                certFingerprint: tlsEngine.getFingerprint(),
                deviceId: pending.deviceId,
                isAuthorized: true,
              },
            });
          }

          // Broadcast updated status
          broadcastPacket({
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'BRIDGE_STATUS',
            payload: {
              status: 'online',
              pairedDevice,
              requiresPairing: false,
              certFingerprint: tlsEngine.getFingerprint(),
              tlsEnabled: true,
              remoteFeatures: getPublicRemoteFeaturesSummary(),
            },
          });
        } else {
          console.log(`[Security] Device DENIED by desktop user: ${pending.deviceName} (${deviceId})`);
          if (pending.socket) {
            sendWsPacket(pending.socket, {
              magic: 'SK',
              version: 1,
              packetId: Date.now(),
              timestamp: Date.now(),
              packetType: 'PAIR_REJECT',
              payload: {
                status: 'rejected',
                error: 'DECLINED_BY_DESKTOP',
                message: 'Pairing request was declined on desktop.',
              },
            });
          }
        }
      }
      return;
    }

    // Unpair request from phone or desktop (Step 11: owner or self-only + immediate socket close)
    if (packet.packetType === 'UNPAIR_REQUEST') {
      const isOwner = Boolean(socket.isLocalDesktop);
      if (!isOwner && (!socket.isAuthorized || !socket.deviceId)) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'unauthorized', code: 'UNAUTHORIZED', action: 'UNPAIR_REQUEST', error: 'Authorized device or desktop owner required.' },
        });
        return;
      }
      const requestedDeviceId = packet.payload?.deviceId || null;
      if (!isOwner && requestedDeviceId && requestedDeviceId !== socket.deviceId) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'FORBIDDEN', action: 'UNPAIR_REQUEST', error: 'Devices can only unpair themselves.' },
        });
        return;
      }
      const deviceId = isOwner
        ? (requestedDeviceId || (pairedDevice ? pairedDevice.id : null))
        : socket.deviceId;
      const aliasIds = deviceId ? getDeviceAliasIds(deviceId) : new Set();

      if (deviceId && trustedDevices.has(deviceId)) {
        deleteTrustedDeviceAndAliases(deviceId);
        saveTrustStore(trustedDevices);
        console.log(`[Security] Unpaired device: ${deviceId}`);
      }
      if (isOwner && packet.payload?.forget) {
        if (deviceId && trustedDevices.has(deviceId)) {
          deleteTrustedDeviceAndAliases(deviceId);
        } else if (!requestedDeviceId) {
          clearAllReplayState();
          trustedDevices.clear();
        }
        saveTrustStore(trustedDevices);
        console.log('[Security] Cleared trust store credentials on unpair/forget.');
      }

      if (isOwner && (!deviceId || (packet.payload?.forget && !requestedDeviceId))) {
        pairedDevice = null;
        revokeAllDeviceSockets({ deviceId, reason: packet.payload?.reason || 'Device unpaired and forgotten by desktop' }, 4001, 'DEVICE_UNPAIRED');
      } else {
        if (pairedDevice && (!deviceId || aliasIds.has(pairedDevice.id))) {
          pairedDevice = null;
        }
        revokeDeviceSockets(aliasIds, { reason: packet.payload?.reason || 'Device unpaired and forgotten by peer' }, 4001, 'DEVICE_UNPAIRED');
      }

      const remainingDiscovered = getDiscoveredUnpairedDevices();
      // Broadcast updated pairedDevice to remaining clients
      broadcastPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'BRIDGE_STATUS',
        payload: {
          status: 'online',
          service: 'Soko Connection Bridge',
          version: appVersion,
          pairedDevice: pairedDevice && pairedDevice.isAuthorized ? pairedDevice : null,
          requiresPairing: !pairedDevice || !pairedDevice.isAuthorized,
          discoveredDevice: remainingDiscovered[0] || null,
          discoveredDevices: remainingDiscovered,
          remoteFeatures: getPublicRemoteFeaturesSummary(),
        },
      });

      if (isOwner) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'UNPAIR_CONFIRM',
          payload: { success: true, deviceId },
        });
      }
      return;
    }

    // Regenerate PIN packet from desktop (Step 11: owner-only)
    if (packet.packetType === 'REGENERATE_PIN') {
      if (!socket.isLocalDesktop) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'OWNER_ONLY', action: 'REGENERATE_PIN', error: 'Only the desktop owner can regenerate the pairing PIN.' },
        });
        return;
      }
      activeSasPin = generateRandomPin();
      console.log(`[Security] New SAS PIN generated by desktop: ${activeSasPin}`);
      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'PIN_UPDATED',
        payload: { pin: activeSasPin },
      });
      return;
    }

    // Token refresh packet from companion device (Step 12: rate-limited + auth.refresh scope enforced)
    if (packet.packetType === 'TOKEN_REFRESH') {
      const refreshIp = socket.remoteAddress;
      const rl = authRefreshRateLimiter.checkLimit(refreshIp);
      if (!rl.allowed) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { action: 'TOKEN_REFRESH', error: 'RATE_LIMITED', retryAfter: rl.retryAfter, message: 'Too many token refresh attempts.' },
        });
        return;
      }
      const { refreshToken, deviceId } = packet.payload || {};
      const burstKey = deviceId ? `device:${deviceId}` : `ip:${normalizeIp(refreshIp)}`;
      const burst = refreshBurstLimiter.consume(burstKey);
      if (!burst.allowed) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { action: 'TOKEN_REFRESH', error: 'RATE_LIMITED', retryAfter: burst.retryAfter, message: 'Refresh rate limit exceeded.' },
        });
        return;
      }
      const rotateResult = tokenManager.rotateToken(refreshToken, deviceId);
      if (rotateResult.success) {
        authRefreshRateLimiter.recordSuccess(refreshIp);
        socket.isAuthorized = true;
        socket.deviceId = rotateResult.deviceId;
        socket.token = rotateResult.token;
        console.log(`[Security] Successfully rotated token for device: ${rotateResult.deviceId}`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'TOKEN_REFRESH_CONFIRM',
          payload: {
            success: true,
            token: rotateResult.token,
            refreshToken: rotateResult.refreshToken,
            expiresAt: rotateResult.expiresAt,
            deviceId: rotateResult.deviceId,
          },
        });
      } else {
        if (rotateResult.error !== 'SCOPE_DENIED') {
          authRefreshRateLimiter.recordFailure(refreshIp);
        }
        console.warn(`[Security Alert] Rejected invalid token refresh attempt: ${rotateResult.error}`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: {
            action: 'TOKEN_REFRESH',
            error: rotateResult.error,
            message: rotateResult.error === 'SCOPE_DENIED'
              ? "Missing required scope 'auth.refresh'."
              : 'Failed to refresh token: session expired or invalid refresh token.',
          },
        });
      }
      return;
    }

    // Revoke all sessions packet (Step 11: owner-only + one-use confirmation + immediate socket close)
    if (packet.packetType === 'REVOKE_ALL_SESSIONS') {
      if (!socket.isLocalDesktop) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'OWNER_ONLY', action: 'REVOKE_ALL_SESSIONS', error: 'Only the desktop owner can revoke all sessions.' },
        });
        return;
      }
      const confirmResult = confirmationManager.consume({
        confirmationId: packet.payload?.confirmationId,
        action: 'auth.revoke_all',
        principalKey: 'owner',
        target: '*',
      });
      if (!confirmResult.ok) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: {
            status: 'forbidden',
            code: confirmResult.code,
            action: 'REVOKE_ALL_SESSIONS',
            error: 'Valid one-use desktop confirmation required to revoke all sessions.',
          },
        });
        return;
      }
      const count = tokenManager.revokeAllSessions();
      clearAllReplayState();
      revokeAllDeviceSockets({ reason: 'All paired sessions have been revoked by the desktop user' }, 4001, 'ALL_SESSIONS_REVOKED');
      pairedDevice = null;
      activeSasPin = generateRandomPin();
      pendingPairRequests.clear();
      broadcastPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'PIN_UPDATED',
        payload: { pin: activeSasPin },
      });
      broadcastPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'BRIDGE_STATUS',
        payload: {
          status: 'online',
          service: 'Soko Connection Bridge',
          version: appVersion,
          pairedDevice: null,
          requiresPairing: true,
          certFingerprint: tlsEngine.getFingerprint(),
          tlsEnabled: true,
          remoteFeatures: getPublicRemoteFeaturesSummary(),
        },
      });
      console.log(`[Security] Revoked all paired sessions (${count} total). PIN refreshed.`);
      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'REVOKE_ALL_CONFIRM',
        payload: { success: true, revokedCount: count },
      });
      return;
    }

    // Native Token Stats query (Step 11: telemetry.read scope)
    if (packet.packetType === 'FETCH_TOKEN_STATS') {
      if (!socket.isAuthorized) {
        console.warn(`[Security Alert] Blocked FETCH_TOKEN_STATS from unauthorized socket ${socket.remoteAddress}`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: {
            status: 'unauthorized',
            action: 'FETCH_TOKEN_STATS',
            error: 'Unauthorized: Complete SAS PIN pairing to view token stats.'
          },
        });
        return;
      }
      if (!isRemoteScopeAllowed(resolveWsAuthorizedOwner(socket), 'telemetry.read')) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: 'FETCH_TOKEN_STATS', error: "Missing required scope 'telemetry.read'." },
        });
        return;
      }
      const stats = scanNativeTokenUsage();
      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'TOKEN_STATS_UPDATE',
        payload: stats,
      });
      return;
    }

    // Live Agent Activity query (Step 11: agent.read scope)
    if (packet.packetType === 'FETCH_AGENT_ACTIVITY' || packet.packetType === 'FETCH_AGENT_SESSIONS') {
      if (!socket.isAuthorized) {
        console.warn(`[Security Alert] Blocked ${packet.packetType} from unauthorized socket ${socket.remoteAddress}`);
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: {
            status: 'unauthorized',
            action: packet.packetType,
            error: 'Unauthorized: Complete SAS PIN pairing to view agent telemetry.'
          },
        });
        return;
      }
      if (!isRemoteScopeAllowed(resolveWsAuthorizedOwner(socket), 'agent.read')) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: packet.packetType, error: "Missing required scope 'agent.read'." },
        });
        return;
      }
      const activity = checkActiveAgentActivity();
      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'AGENT_ACTIVITY_STATUS',
        payload: activity,
      });
      if (agentSessionManager) {
        const sessions = agentSessionManager.discoverSessions();
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'FETCH_AGENT_SESSIONS_RESULT',
          payload: { sessions },
        });
      }
      return;
    }

    // Set Focused Agent Session (Step 11: owner-only HUD mutation)
    if (packet.packetType === 'SET_FOCUSED_AGENT_SESSION') {
      if (!socket.isLocalDesktop) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'OWNER_ONLY', action: 'SET_FOCUSED_AGENT_SESSION', error: 'Only the desktop owner can change the focused HUD session.' },
        });
        return;
      }
      focusedSessionId = packet.payload?.sessionId || null;
      broadcastAgentActivity();
      return;
    }

    // Simulate Agent Activity (Step 11: owner-only)
    if (packet.packetType === 'SIMULATE_AGENT_ACTIVITY') {
      if (!socket.isLocalDesktop) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'OWNER_ONLY', action: 'SIMULATE_AGENT_ACTIVITY', error: 'Only the desktop owner can simulate agent activity.' },
        });
        return;
      }
      simulateAgent(packet.payload?.agent, packet.payload?.detail, packet.payload?.durationMs);
      return;
    }

    // Stop Terminal Stream / Unsubscribe from live transcript deltas
    if (packet.packetType === 'AGENT_STOP_TERMINAL_STREAM' ||
        packet.packetType === 'AGENT_UNSUBSCRIBE_SESSION' ||
        (packet.packetType === 'AGENT_ACTIVITY_STATUS' && packet.payload?.action === 'stop_stream')) {
      if (!socket.isAuthorized) return;
      const sId = packet.payload?.sessionId;
      removeStreamSubscriber(sId, socket);
      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'AGENT_STREAM_STATUS',
        payload: {
          sessionId: sId || null,
          streaming: false,
        },
      });
      return;
    }

    // Fetch Agent Transcript History & Live Stream Subscription
    if (packet.packetType === 'AGENT_GET_TRANSCRIPT_HISTORY' ||
        packet.packetType === 'AGENT_SUBSCRIBE_SESSION' ||
        packet.packetType === 'AGENT_START_TERMINAL_STREAM' ||
        packet.packetType === 'AGENT_TRANSCRIPT_HISTORY') {
      if (!socket.isAuthorized) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'unauthorized', error: 'Pairing required to view agent transcript.' },
        });
        return;
      }
      const wsReadOwner = resolveWsAuthorizedOwner(socket);
      if (!isRemoteScopeAllowed(wsReadOwner, 'agent.read')) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: packet.packetType, error: "Missing required scope 'agent.read'." },
        });
        return;
      }
      let sId = packet.payload?.sessionId || currentAgentActivity.sessionId;
      if (!sId && agentSessionManager) {
        const discovered = agentSessionManager.discoverSessions();
        if (discovered && discovered.length > 0) {
          sId = discovered[0].sessionId;
        }
      }

      const shouldStream = packet.packetType === 'AGENT_START_TERMINAL_STREAM' ||
                           (packet.packetType === 'AGENT_SUBSCRIBE_SESSION' && packet.payload?.stream !== false) ||
                           (packet.packetType === 'AGENT_TRANSCRIPT_HISTORY' && packet.payload?.stream !== false) ||
                           Boolean(packet.payload?.stream);

      if (agentSessionManager && sId) {
        const hist = agentSessionManager.getTranscriptHistory(sId, { maxTurns: packet.payload?.maxTurns || 30 });
        if (hist.success && shouldStream) addStreamSubscriber(sId, socket);
        if (hist.success && hist.cursor) {
          activeSessionCursors.set(sId, hist.cursor);
        }
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'AGENT_TRANSCRIPT_HISTORY',
          payload: {
            ...hist,
            sessionId: sId,
            streaming: Boolean(hist.success && shouldStream),
          },
        });
      } else {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'AGENT_TRANSCRIPT_HISTORY',
          payload: { success: false, sessionId: sId || null, streaming: false, error: 'No agent session is available.' },
        });
      }
      return;
    }

    // Dispatch User Prompt to Agent Session (Step 11: scoped, toggled, encrypted, workspace-bound, destructive-confirmed)
    if (packet.packetType === 'AGENT_SEND_PROMPT') {
      if (!socket.isAuthorized) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'unauthorized', error: 'Pairing required to dispatch prompts.' },
        });
        return;
      }
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!wsOwner) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'unauthorized', error: 'Authorized identity required to dispatch prompts.' },
        });
        return;
      }
      if (!wsOwner.isLoopback && !socket.encrypted && !isEncryptedEnvelope) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'AGENT_PROMPT_RESULT',
          payload: { success: false, code: 'SECURE_CHANNEL_REQUIRED', error: 'A secure encrypted paired session is required to send an instruction.' },
        });
        return;
      }
      if (!wsOwner.isLoopback && !remoteFeatures.remoteAgentDispatchEnabled) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'AGENT_PROMPT_RESULT',
          payload: { success: false, code: 'FEATURE_DISABLED', error: 'Remote agent dispatch is disabled in desktop security settings.' },
        });
        return;
      }
      if (!isRemoteScopeAllowed(wsOwner, 'agent.prompt')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'AGENT_PROMPT_RESULT',
          payload: { success: false, code: 'SCOPE_DENIED', error: "Missing required scope 'agent.prompt'." },
        });
        return;
      }
      const sId = packet.payload?.sessionId || currentAgentActivity.sessionId;
      const prompt = packet.payload?.prompt;
      if (!agentSessionManager || !sId || !prompt || typeof prompt !== 'string') {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'AGENT_PROMPT_RESULT',
          payload: { success: false, error: 'Session ID and prompt are required.' },
        });
        return;
      }
      if (!wsOwner.isLoopback && isDestructivePrompt(prompt)) {
        const confirmResult = confirmationManager.consume({
          confirmationId: packet.payload?.confirmationId,
          action: 'agent.destructive_prompt',
          principalKey: wsOwner.deviceKey,
          target: JSON.stringify({ sessionId: sId, promptSha256: sha256Hex(prompt) }),
        });
        if (!confirmResult.ok) {
          sendWsPacket(socket, {
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'AGENT_PROMPT_RESULT',
            payload: {
              success: false,
              code: confirmResult.code,
              error: 'Destructive remote prompt requires a valid one-use desktop confirmation.',
            },
          });
          return;
        }
      }

      const dispatchOpts = wsOwner.isLoopback ? {} : { approvedWorkspaces: remoteFeatures.approvedWorkspaces };
      agentSessionManager.dispatchPrompt(sId, prompt, dispatchOpts)
        .then((result) => {
          sendWsPacket(socket, {
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'AGENT_PROMPT_RESULT',
            payload: result,
          });
          broadcastAgentActivity();
        })
        .catch((err) => {
          sendWsPacket(socket, {
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'AGENT_PROMPT_RESULT',
            payload: { success: false, ...(err.code ? { code: err.code } : {}), error: err.message },
          });
        });
      return;
    }

    // Guard privileged packets against unauthorized sockets (Step 12: includes audio/music/git)
    const PRIVILEGED_PACKETS = [
      'CLI_EXECUTE',
      'FILE_OFFER',
      'FILE_START',
      'FILE_PROGRESS',
      'FILE_COMPLETED',
      'FILE_CANCEL',
      'FILE_RETRY',
      'NOTIFICATION_POST',
      'AGENT_SEND_PROMPT',
      'AUDIO_CONTROL',
      'AUDIO_MUTE_SPEAKER',
      'MUSIC_NOW_PLAYING',
      'GIT_ACTIVITY_EVENT',
    ];
    if (PRIVILEGED_PACKETS.includes(packet.packetType) && !socket.isAuthorized) {
      console.warn(`[Security Alert] Blocked privileged packet ${packet.packetType} from unauthorized socket.`);
      sendWsPacket(socket, {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'SECURITY_ALERT',
        payload: {
          status: 'unauthorized',
          action: packet.packetType,
          error: 'Device is not authorized. Complete PIN pairing and desktop approval first.'
        },
      });
      return;
    }

    // Forward file offer and transfer stream packets to peer clients (Step 12: files.write scope)
    if (packet.packetType === 'FILE_OFFER' || packet.packetType === 'FILE_START' || packet.packetType === 'FILE_PROGRESS' || packet.packetType === 'FILE_COMPLETED') {
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!isRemoteScopeAllowed(wsOwner, 'files.write')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: packet.packetType, error: "Missing required scope 'files.write'." },
        });
        return;
      }
      broadcastPacket(packet, socket);
      return;
    }

    // Cancel file transfer packet from phone or desktop (Step 10/12: files.write own or files.manage)
    if (packet.packetType === 'FILE_CANCEL') {
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!wsOwner) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'unauthorized', action: 'FILE_CANCEL', error: 'Authorized device identity required.' },
        });
        return;
      }
      if (!isRemoteScopeAllowed(wsOwner, 'files.write') && !isRemoteScopeAllowed(wsOwner, 'files.manage')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: 'FILE_CANCEL', error: "Missing required scope 'files.write' or 'files.manage'." },
        });
        return;
      }
      const reqId = packet.payload?.transferId || packet.payload?.id || null;
      const result = cancelTransferForOwner(wsOwner, reqId, packet.payload?.error || 'Cancelled by peer', true);
      if (!result.ok) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: result.status === 403 ? 'forbidden' : 'error', code: result.code, action: 'FILE_CANCEL', error: result.error },
        });
      }
      return;
    }

    // Retry file transfer packet from phone or desktop (Step 12: files.write scope)
    if (packet.packetType === 'FILE_RETRY') {
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!wsOwner) return;
      if (!isRemoteScopeAllowed(wsOwner, 'files.write')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: 'FILE_RETRY', error: "Missing required scope 'files.write'." },
        });
        return;
      }
      startSimulatedTransfer(packet.payload?.filename || 'soko-v1.0.0-release.apk', wsOwner.deviceKey, wsOwner.isLoopback);
      return;
    }

    // Remote CLI execution over WebSocket (Step 11: toggle + cli.read scope + no arbitrary args)
    if (packet.packetType === 'CLI_EXECUTE') {
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!wsOwner) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'unauthorized', action: 'CLI_EXECUTE', error: 'Authorized identity required.' },
        });
        return;
      }
      const payloadObj = packet.payload && typeof packet.payload === 'object' ? packet.payload : {};
      if (
        Object.prototype.hasOwnProperty.call(payloadObj, 'args') ||
        Object.prototype.hasOwnProperty.call(payloadObj, 'argv') ||
        Object.prototype.hasOwnProperty.call(payloadObj, 'flags') ||
        Object.prototype.hasOwnProperty.call(payloadObj, 'params')
      ) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'CLI_ARGS_REJECTED', action: 'CLI_EXECUTE', error: 'Arbitrary CLI arguments are not permitted.' },
        });
        return;
      }
      if (!wsOwner.isLoopback && !remoteFeatures.remoteCliEnabled) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'FEATURE_DISABLED', action: 'CLI_EXECUTE', error: 'Remote CLI is disabled in desktop security settings.' },
        });
        return;
      }
      if (!isRemoteScopeAllowed(wsOwner, 'cli.read')) {
        sendWsPacket(socket, {
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: 'CLI_EXECUTE', error: "Missing required scope 'cli.read'." },
        });
        return;
      }
      const rawCommand = payloadObj.command || (typeof payloadObj.commandId === 'string' ? payloadObj.commandId.replace(/^(cmd-|agy-)/, '') : 'sysinfo');
      executeWhitelistedCli(rawCommand);
      return;
    }

    // Media player control over WebSocket (Step 12: audio.control scope)
    if (packet.packetType === 'AUDIO_CONTROL') {
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!isRemoteScopeAllowed(wsOwner, 'audio.control')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: 'AUDIO_CONTROL', error: "Missing required scope 'audio.control'." },
        });
        return;
      }
      controlMediaPlayback(packet.payload?.action, packet.payload?.playerId, socket)
        .catch(() => console.warn('[Bridge Audio] Media command failed'));
      return;
    }

    // Speaker mute toggle over WebSocket (Step 12: audio.control scope)
    if (packet.packetType === 'AUDIO_MUTE_SPEAKER') {
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!isRemoteScopeAllowed(wsOwner, 'audio.control')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: 'AUDIO_MUTE_SPEAKER', error: "Missing required scope 'audio.control'." },
        });
        return;
      }
      if (typeof packet.payload?.mute === 'boolean') {
        setSpeakerMute(packet.payload.mute);
      } else {
        toggleSpeakerMute();
      }
      broadcastAudioStatus();
      return;
    }

    // YouTube / Offline Music Connector Track Broadcast (Step 12: audio.control scope)
    if (packet.packetType === 'MUSIC_NOW_PLAYING') {
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!isRemoteScopeAllowed(wsOwner, 'audio.control')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: 'MUSIC_NOW_PLAYING', error: "Missing required scope 'audio.control'." },
        });
        return;
      }
      publishMusicMetadata(packet.payload);
      return;
    }

    // Git Activity Event (Step 12: owner-only)
    if (packet.packetType === 'GIT_ACTIVITY_EVENT') {
      if (!socket.isLocalDesktop) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'OWNER_ONLY', action: 'GIT_ACTIVITY_EVENT', error: 'Only the desktop owner can emit git activity events.' },
        });
        return;
      }
      if (packet.payload?.action) {
        broadcastGitActivity(packet.payload.action);
      }
      return;
    }

    // Companion device announced from mobile UI
    if (packet.packetType === 'COMPANION_ANNOUNCE') {
      const devId = packet.payload?.deviceId || socket.deviceId || `dev-${Date.now()}`;
      socket.deviceId = devId;
      socket.deviceName = packet.payload?.deviceName;
      socket.deviceModel = packet.payload?.model;
      const token = packet.payload?.token;

      // Only authorize if valid non-expired token exists in trustedDevices!
      const matched = findValidTrustedDevice(token, devId);
      if (matched) {
        const matchedDev = matched.device;
        const matchedId = matched.deviceId;
        socket.isAuthorized = true;
        socket.deviceId = matchedId;
        socket.token = token;
        pairedDevice = {
          id: matchedId,
          name: packet.payload?.deviceName || matchedDev.name || 'Mobile Companion (Android)',
          model: packet.payload?.model || matchedDev.model || 'Soko Mobile Companion v1.0.0',
          rssi: packet.payload?.rssi || -45,
          pingMs: 10,
          transport: 'dual',
          batteryLevel: packet.payload?.batteryLevel || 95,
          lastSeen: Date.now(),
          isAuthorized: true,
        };
      } else {
        socket.isAuthorized = socket.isLocalDesktop;
      }

      const discoveredNow = getDiscoveredUnpairedDevices();
      broadcastPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'BRIDGE_STATUS',
        payload: {
          status: 'online',
          service: 'Soko Connection Bridge',
          version: appVersion,
          pairedDevice: pairedDevice && pairedDevice.isAuthorized ? pairedDevice : null,
          discoveredDevice: discoveredNow[0] || null,
          discoveredDevices: discoveredNow,
          activeClients: activeClients.size,
        },
      });
      return;
    }

    if (packet.packetType === 'NOTIFICATION_POST') {
      const wsOwner = resolveWsAuthorizedOwner(socket);
      if (!isRemoteScopeAllowed(wsOwner, 'notify.write')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SCOPE_DENIED', action: 'NOTIFICATION_POST', error: "Missing required scope 'notify.write'." },
        });
        return;
      }
      if (wsOwner && !wsOwner.isLoopback && packet.payload && (packet.payload.packageName === 'com.soko.cli' || packet.payload.package_name === 'com.soko.cli')) {
        sendWsPacket(socket, {
          magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
          packetType: 'SECURITY_ALERT',
          payload: { status: 'forbidden', code: 'SPOOFED_PACKAGE', action: 'NOTIFICATION_POST', error: 'Remote devices cannot impersonate com.soko.cli notifications.' },
        });
        return;
      }
      if (pairedDevice) {
        pairedDevice.lastSeen = Date.now();
      }
      broadcastPacket(packet, socket);
      console.log(`[Bridge WS] Relayed packet: ${packet.packetType}`);
      return;
    }

    // Step 12: Explicit allowlist for peer relay (reject arbitrary unknown packet types)
    const ALLOWED_RELAY_PACKETS = new Set(['AUDIO_STATUS', 'AGENT_ACTIVITY_STATUS']);
    if (!ALLOWED_RELAY_PACKETS.has(packet.packetType)) {
      sendWsPacket(socket, {
        magic: 'SK', version: 1, packetId: Date.now(), timestamp: Date.now(),
        packetType: 'SECURITY_ALERT',
        payload: { status: 'forbidden', code: 'UNSUPPORTED_PACKET_TYPE', action: String(packet.packetType || ''), error: 'Packet type is not permitted for relay.' },
      });
      return;
    }
    if (!socket.isLocalDesktop && !socket.isAuthorized) {
      return;
    }
    broadcastPacket(packet, socket);
    console.log(`[Bridge WS] Relayed packet: ${packet.packetType}`);
  } catch (e) {
    // Ping/pong or malformed frame
  }
}

/**
 * Safely executes a whitelisted CLI command with strict defenses against:
 * 1. Hanging / Freezing (6s timeout kills process)
 * 2. Memory explosion (512KB buffer limit)
 * 3. Empty or null output (guaranteed fallback)
 * 4. WebSocket & HTTP parity
 */
function executeWhitelistedCli(command, onFinished = null) {
  const isValidKey = typeof command === 'string' && Object.prototype.hasOwnProperty.call(CLI_WHITELIST, command);
  const whitelisted = isValidKey ? CLI_WHITELIST[command] : null;
  if (!whitelisted) {
    const safeLabel = typeof command === 'string' ? command.slice(0, 40) : '<invalid>';
    console.warn(`[Security Alert] Unauthorized CLI command attempt blocked: '${safeLabel}'`);
    const errPayload = {
      commandId: `cmd-${safeLabel}`,
      title: 'Security Alert',
      status: 'failed',
      startedAt: Date.now(),
      lastOutputLine: `Security violation: Command '${safeLabel}' not permitted in execution whitelist.`,
      output: `Security violation: Command '${safeLabel}' not permitted in execution whitelist.`,
      exitCode: 403,
    };
    broadcastPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'CLI_OUTPUT_STREAM',
      payload: errPayload,
    });
    if (onFinished) onFinished(403, { error: errPayload.lastOutputLine, exitCode: 403 });
    return;
  }

  console.log(`[Bridge CLI] Executing authorized command: ${command}`);

  // Notify start to all connected clients
  broadcastPacket({
    magic: 'SK',
    version: 1,
    packetId: Date.now(),
    timestamp: Date.now(),
    packetType: 'CLI_EXECUTE',
    payload: {
      commandId: `cmd-${command}`,
      title: whitelisted.title || `Remote CLI (${command})`,
      command: command,
      status: 'running',
      startedAt: Date.now(),
      lastOutputLine: `Running: ${whitelisted.title}...`,
    },
  });

  const emitResult = (error, stdout, stderr, isTimeout = false) => {
    let fullOutput = (stdout || '').trim();
    if (typeof whitelisted.transform === 'function' && fullOutput) {
      fullOutput = whitelisted.transform(fullOutput).trim();
    }
    if (!fullOutput && stderr) fullOutput = (stderr || '').trim();

    if (isTimeout) {
      fullOutput = 'Command timed out after 6 seconds (terminated to prevent hanging).';
    } else if (!fullOutput) {
      fullOutput = 'Command completed successfully (zero output returned).';
    }

    const lines = fullOutput.split('\n').map((l) => l.trim()).filter(Boolean);
    const firstLine = lines[0] || fullOutput;
    const isFailed = Boolean(error && !isTimeout && error.code !== 0);
    const finishPayload = {
      commandId: `cmd-${command}`,
      title: whitelisted.title,
      command: command,
      status: isFailed ? 'failed' : 'completed',
      startedAt: Date.now(),
      lastOutputLine: firstLine,
      output: fullOutput,
      exitCode: error ? (typeof error.code === 'number' ? error.code : 1) : 0,
    };

    broadcastPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'CLI_OUTPUT_STREAM',
      payload: finishPayload,
    });

    broadcastPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'NOTIFICATION_POST',
      payload: {
        id: `cli-done-${command}-${Date.now()}`,
        appName: 'Soko CLI',
        packageName: 'com.soko.cli',
        title: `${whitelisted.title || command}: ${isFailed ? 'Failed' : 'Completed'}`,
        body: firstLine || (isFailed ? 'Command execution failed' : 'Command completed successfully'),
        message: firstLine || (isFailed ? 'Command execution failed' : 'Command completed successfully'),
        priority: isFailed ? 'high' : 'normal',
        timestamp: Date.now(),
        isTaskDone: true,
        commandId: `cmd-${command}`,
      },
    });

    if (onFinished) {
      onFinished(isFailed ? 500 : 200, { success: !isFailed, ...finishPayload });
    }
  };

  if (typeof whitelisted.handler === 'function') {
    try {
      const output = whitelisted.handler();
      emitResult(null, output, '', false);
    } catch (e) {
      emitResult(e, '', e.message, false);
    }
    return;
  }

  const execOpts = {
    cwd: path.resolve(__dirname, '..'),
    timeout: 6000,
    maxBuffer: 512 * 1024,
    shell: false,
    env: { ...process.env, TERM: 'dumb', CI: 'true' },
  };

  if (typeof whitelisted.asyncHandler === 'function') {
    Promise.resolve(whitelisted.asyncHandler(execOpts))
      .then((r) => emitResult(r.error, r.stdout, r.stderr, Boolean(r.error && (r.error.killed || r.error.signal === 'SIGTERM'))))
      .catch((e) => emitResult(e, '', e.message, false));
    return;
  }

  const isWin = os.platform() === 'win32';
  const file = isWin && whitelisted.fileWin ? whitelisted.fileWin : whitelisted.file;
  const args = isWin && whitelisted.argsWin ? Array.from(whitelisted.argsWin) : Array.from(whitelisted.args || []);
  if (!file) {
    emitResult(null, 'Task completed successfully.', '', false);
    return;
  }

  execFile(file, args, execOpts, (error, stdout, stderr) => {
    const isTimeout = Boolean(error && (error.killed || error.signal === 'SIGTERM'));
    emitResult(error, stdout, stderr, isTimeout);
  });
}

/**
 * Verifies if an HTTP request is authorized.
 * Requests from local desktop (127.0.0.1, ::1) are inherently authorized.
 * Requests from remote network interfaces (LAN/Wi-Fi/Hotspot) MUST present
 * a valid Bearer token matching a trusted paired device in trustedDevices.
 */
function isRequestAuthorized(req) {
  req._authDeviceId = null;
  const remoteIp = req.socket.remoteAddress;
  const isLocal = (remoteIp === '127.0.0.1' || remoteIp === '::1' || remoteIp === '::ffff:127.0.0.1')
    && !req.headers['x-simulate-remote-ip'];
  if (isLocal) return true;

  let token = null;
  const authHeader = req.headers['authorization'] || '';
  if (authHeader.startsWith('Bearer ')) {
    token = authHeader.substring(7).trim();
  } else if (authHeader.startsWith('Token ')) {
    token = authHeader.substring(6).trim();
  } else {
    try {
      const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      token = url.searchParams.get('token');
    } catch {}
  }

  if (!token) return false;

  const validation = tokenManager.validateToken(token);
  if (validation.valid) {
    req._authDeviceId = (validation.device && validation.device.id) || null;
    return true;
  }
  if (validation.expired) {
    req._tokenExpired = true;
    console.warn(`[Security Alert] Rejected request with expired Bearer token (> 30 days old) from ${remoteIp}`);
  }

  return false;
}

function rejectUnauthorized(res, req = null) {
  const isExpired = req && req._tokenExpired;
  const corsHeaders = corsHardener.getCorsHeaders(req || { headers: {} });
  res.writeHead(401, {
    'Content-Type': 'application/json',
    ...corsHeaders,
  });
  res.end(
    JSON.stringify({
      error: isExpired
        ? 'Unauthorized: Bearer token has expired after 30 days. Complete PIN pairing on Desktop Island first.'
        : 'Unauthorized: Remote device is not paired or missing valid bearer token. Complete PIN pairing on Desktop Island first.',
      code: 401,
      tokenExpired: Boolean(isExpired),
      requiresPairing: true,
    })
  );
}

// HTTP Server request handler for Mobile UI and REST endpoints
function sendUploadError(req, res, statusCode, code, errorMessage) {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const body = JSON.stringify({ error: errorMessage, code });
  try {
    req.pause();
    res.writeHead(statusCode, {
      'Content-Type': 'application/json',
      'Connection': 'close',
      'Content-Length': Buffer.byteLength(body),
    });
    let finTimer = null;
    const clearTimers = () => {
      clearTimeout(destroyTimer);
      if (finTimer) {
        clearTimeout(finTimer);
        finTimer = null;
      }
    };
    const destroyTimer = setTimeout(() => {
      if (req.socket && !req.socket.destroyed) req.socket.destroy();
    }, 1000);
    if (typeof destroyTimer.unref === 'function') destroyTimer.unref();
    if (req.socket) req.socket.once('close', clearTimers);
    res.once('finish', () => {
      clearTimeout(destroyTimer);
      // Half-close gracefully so clients read the HTTP error JSON before any kernel RST
      // from unread request bytes still in the receive buffer.
      if (req.socket && !req.socket.destroyed) {
        try { req.socket.end(); } catch (_) {}
      }
      finTimer = setTimeout(() => {
        if (req.socket && !req.socket.destroyed) req.socket.destroy();
      }, 500);
      if (typeof finTimer.unref === 'function') finTimer.unref();
    });
    res.end(body);
  } catch (_) {
    try {
      if (req.socket && !req.socket.destroyed) req.socket.destroy();
    } catch (_) {}
  }
}

const serverHandler = (req, res, options = {}) => {
  const isAuthorized = isRequestAuthorized(req);

  // 1. Host and Origin header validation (Strict CORS & DNS Rebinding Hardening)
  if (!corsHardener.validateRequest(req, res, { hasValidBearerToken: isAuthorized })) {
    return;
  }

  // 2. Preflight OPTIONS requests
  if (corsHardener.handlePreflight(req, res, { hasValidBearerToken: isAuthorized })) {
    return;
  }

  // 3. Set explicit CORS headers based on validated origin (never wildcard '*')
  const corsHeaders = corsHardener.getCorsHeaders(req, { hasValidBearerToken: isAuthorized });
  for (const [k, v] of Object.entries(corsHeaders)) {
    res.setHeader(k, v);
  }

  // 4. Intercept res.writeHead to guarantee '*' is never sent to browser
  const origWriteHead = res.writeHead;
  res.writeHead = function (code, msg, headers) {
    let h = headers;
    let m = msg;
    if (typeof msg === 'object' && msg !== null && !headers) {
      h = msg;
      m = undefined;
    }
    if (h && typeof h === 'object') {
      if (h['Access-Control-Allow-Origin'] === '*') {
        const origin = corsHeaders['Access-Control-Allow-Origin'];
        if (origin) {
          h['Access-Control-Allow-Origin'] = origin;
          h['Vary'] = 'Origin';
        } else {
          delete h['Access-Control-Allow-Origin'];
        }
      }
    }
    return m !== undefined ? origWriteHead.call(this, code, m, h) : origWriteHead.call(this, code, h);
  };

  const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);

  // Restore automatic 100 Continue for non-upload routes; /api/upload gates it after auth/length/quota checks.
  if (
    options &&
    options.isExpectContinue &&
    !(url.pathname === '/api/upload' && (req.method === 'POST' || req.method === 'PUT')) &&
    !res.headersSent &&
    !res.destroyed
  ) {
    res.writeContinue();
  }

  // 0. Zero-Configuration Network Discovery & QR Endpoints (Step 12: omit SAS PIN for non-loopback callers)
  if (url.pathname === '/api/discovery' || url.pathname === '/api/discovery/qr') {
    const discOwner = resolveHttpAuthorizedOwner(req);
    const isLocalOwner = Boolean(discOwner && discOwner.isLoopback);
    if (!isLocalOwner && url.pathname === '/api/discovery/qr') {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Pairing QR codes are only served to the desktop owner.' }));
      return;
    }
    if (!isLocalOwner && url.pathname === '/api/discovery') {
      if (url.searchParams.get('format') === 'qr' || url.searchParams.get('format') === 'svg') {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Pairing QR codes are only served to the desktop owner.' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-cache, no-store, must-revalidate' });
      res.end(JSON.stringify({
        service: 'soko',
        protocol: 'soko-v1',
        version: appVersion,
        port: PORT,
        tls: true,
        certFingerprint: tlsEngine.getFingerprint(),
        requiresPairing: !pairedDevice || !pairedDevice.isAuthorized,
        paired: Boolean(pairedDevice && pairedDevice.isAuthorized),
        timestamp: Date.now(),
      }));
      return;
    }
    if (handleDiscoveryHttpRequest(req, res, {
      name: `Soko (${os.hostname()})`,
      port: PORT,
      addresses: getLocalIps(),
      sasPin: activeSasPin,
      tls: true,
      certFingerprint: tlsEngine.getFingerprint(),
      paired: pairedDevice && pairedDevice.isAuthorized,
      version: appVersion,
    })) {
      return;
    }
  }

  // 1. Serve Mobile Companion Web App
  if (url.pathname === '/' || url.pathname === '/mobile' || url.pathname === '/companion') {
    if (fs.existsSync(COMPANION_INDEX)) {
      try {
        let html = fs.readFileSync(COMPANION_INDEX, 'utf8');
        const defaultIp = `${getLocalIps()[0] || '192.168.31.210'}:${PORT}`;
        html = html.replace('window.SOKO_BRIDGE_DEFAULT_IP = "";', `window.SOKO_BRIDGE_DEFAULT_IP = "${defaultIp}";`);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
      } catch (e) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        fs.createReadStream(COMPANION_INDEX).pipe(res);
      }
      return;
    }
  }

  // Serve static companion assets (e.g. /qr/universalScanner.js, /icon.png)
  if ((req.method === 'GET' || req.method === 'HEAD') && !url.pathname.startsWith('/api/') && !url.pathname.startsWith('/transfers/')) {
    const companionDir = path.resolve(path.dirname(COMPANION_INDEX));
    const companionDirWithSep = companionDir.endsWith(path.sep) ? companionDir : companionDir + path.sep;
    const safeRel = path.normalize(url.pathname).replace(/^(\.\.[\/\\])+/, '');
    const candidatePath = path.resolve(companionDir, '.' + safeRel);
    if ((candidatePath === companionDir || candidatePath.startsWith(companionDirWithSep)) && fs.existsSync(candidatePath)) {
      try {
        const realCandidatePath = fs.realpathSync(candidatePath);
        const realCompanionDir = fs.realpathSync(companionDir);
        const realCompanionWithSep = realCompanionDir.endsWith(path.sep) ? realCompanionDir : realCompanionDir + path.sep;
        if (realCandidatePath.startsWith(realCompanionWithSep) && fs.statSync(realCandidatePath).isFile()) {
          const ext = path.extname(realCandidatePath).toLowerCase();
          const mimeTypes = {
            '.js': 'application/javascript; charset=utf-8',
            '.css': 'text/css; charset=utf-8',
            '.png': 'image/png',
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg',
            '.svg': 'image/svg+xml',
            '.ico': 'image/x-icon',
            '.json': 'application/json',
          };
          const contentType = mimeTypes[ext] || 'application/octet-stream';
          res.writeHead(200, {
            'Content-Type': contentType,
            'Cache-Control': 'public, max-age=3600',
            'Access-Control-Allow-Origin': '*',
          });
          if (req.method === 'HEAD') {
            res.end();
          } else {
            fs.createReadStream(realCandidatePath).pipe(res);
          }
          return;
        }
      } catch {}
    }
  }

  // 2. Health and discovery status (Step 12: minimize unauth response)
  if (url.pathname === '/api/status' && req.method === 'GET') {
    const hasAuthorizedRemote = Array.from(activeClients).some((c) => !c.isLocalDesktop && c.isAuthorized);
    if (!hasAuthorizedRemote) {
      pairedDevice = null;
    }
    const statusAuthed = isRequestAuthorized(req);
    const statusOwner = statusAuthed ? resolveHttpAuthorizedOwner(req) : null;
    const canViewDetails = Boolean(statusOwner && isRemoteScopeAllowed(statusOwner, 'device.read'));
    const basePayload = {
      status: 'online',
      service: 'Soko Connection Bridge',
      version: appVersion,
      port: PORT,
      requiresPairing: !pairedDevice || !pairedDevice.isAuthorized,
      certFingerprint: tlsEngine.getFingerprint(),
      tlsEnabled: true,
      security: {
        rateLimiting: true,
        tokenExpiryDays: 30,
        osTrustStore: true,
        tlsFingerprint: tlsEngine.getFingerprint(),
      },
      remoteFeatures: getPublicRemoteFeaturesSummary(),
    };
    if (canViewDetails) {
      const discovered = getDiscoveredUnpairedDevices();
      basePayload.activeClients = activeClients.size;
      basePayload.localIps = getLocalIps();
      basePayload.pairedDevice = pairedDevice && pairedDevice.isAuthorized ? pairedDevice : null;
      basePayload.discoveredDevice = discovered[0] || null;
      basePayload.discoveredDevices = discovered;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(basePayload));
    return;
  }

  // 2a. Step 11 (S-04): Owner-only remote feature toggles & approved workspaces
  if (url.pathname === '/api/security/remote-features' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can read remote feature configuration.' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ success: true, ...remoteFeatures }));
    return;
  }

  if (url.pathname === '/api/security/remote-features' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can change remote feature settings.' }));
      return;
    }
    readJsonBody(req, res, 32 * 1024, (data) => {
      try {
        if (data.remoteCliEnabled !== undefined && typeof data.remoteCliEnabled !== 'boolean') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'remoteCliEnabled must be a boolean.' }));
          return;
        }
        if (data.remoteAgentDispatchEnabled !== undefined && typeof data.remoteAgentDispatchEnabled !== 'boolean') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'remoteAgentDispatchEnabled must be a boolean.' }));
          return;
        }
        const next = {
          version: 1,
          remoteCliEnabled: data.remoteCliEnabled !== undefined ? data.remoteCliEnabled : remoteFeatures.remoteCliEnabled,
          remoteAgentDispatchEnabled: data.remoteAgentDispatchEnabled !== undefined ? data.remoteAgentDispatchEnabled : remoteFeatures.remoteAgentDispatchEnabled,
          approvedWorkspaces: Array.from(remoteFeatures.approvedWorkspaces),
        };
        if (data.approvedWorkspaces !== undefined) {
          if (!Array.isArray(data.approvedWorkspaces) || data.approvedWorkspaces.length > 32) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: 'approvedWorkspaces must be an array of up to 32 directory paths.' }));
            return;
          }
          const validatedDirs = [];
          for (const wsDir of data.approvedWorkspaces) {
            if (typeof wsDir !== 'string' || !wsDir.trim()) {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ success: false, error: 'Each approved workspace must be a non-empty directory path.' }));
              return;
            }
            let realDir;
            try {
              realDir = fs.realpathSync(wsDir.trim());
              if (!fs.statSync(realDir).isDirectory()) throw new Error('Not a directory');
            } catch {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ success: false, error: 'Approved workspace path does not exist or is not a directory.' }));
              return;
            }
            if (!validatedDirs.includes(realDir)) validatedDirs.push(realDir);
          }
          next.approvedWorkspaces = validatedDirs;
        }
        remoteFeatures = saveRemoteFeatures(SOKO_CONFIG_DIR, next);
        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'BRIDGE_STATUS',
          payload: {
            status: 'online',
            service: 'Soko Connection Bridge',
            version: appVersion,
            pairedDevice: pairedDevice && pairedDevice.isAuthorized ? pairedDevice : null,
            requiresPairing: !pairedDevice || !pairedDevice.isAuthorized,
            certFingerprint: tlsEngine.getFingerprint(),
            tlsEnabled: true,
            remoteFeatures: getPublicRemoteFeaturesSummary(),
          },
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, ...remoteFeatures }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: err.message }));
      }
    });
    return;
  }

  // 2b. Step 11 (S-04): Owner-only per-device capability scopes
  if (url.pathname === '/api/devices/scopes' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can inspect device scopes.' }));
      return;
    }
    const queryDeviceId = url.searchParams.get('deviceId');
    if (queryDeviceId) {
      if (!trustedDevices.has(queryDeviceId)) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: 'Device not found.' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: true, deviceId: queryDeviceId, scopes: trustStore.getScopes(queryDeviceId) }));
      return;
    }
    const devices = Object.create(null);
    for (const [id] of trustedDevices.entries()) {
      devices[id] = trustStore.getScopes(id);
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ success: true, devices }));
    return;
  }

  if (url.pathname === '/api/devices/scopes' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can update device scopes.' }));
      return;
    }
    readJsonBody(req, res, 32 * 1024, (data) => {
      try {
        const deviceId = typeof data.deviceId === 'string' ? data.deviceId.trim() : '';
        if (!deviceId || !trustedDevices.has(deviceId)) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'Device not found in trust store.' }));
          return;
        }
        const validated = validateRequestedScopes(data.scopes);
        if (!validated.ok) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, code: 'INVALID_SCOPES', error: validated.error }));
          return;
        }
        const prevScopes = trustStore.getScopes(deviceId);
        const aliasIds = getDeviceAliasIds(deviceId);
        const updated = trustStore.setScopes(deviceId, validated.scopes);
        const removedAny = prevScopes.some((s) => !updated.includes(s));
        if (removedAny) {
          for (const client of Array.from(activeClients)) {
            if (!client.isLocalDesktop && client.deviceId && aliasIds.has(client.deviceId)) {
              sendWsPacket(client, {
                magic: 'SK',
                version: 1,
                packetId: Date.now(),
                timestamp: Date.now(),
                packetType: 'SECURITY_ALERT',
                payload: { status: 'forbidden', code: 'SCOPE_REVOKED', error: 'Device permissions were updated. Reconnect required.' },
              });
              closeRevokedSocket(client, 4003, 'DEVICE_SCOPES_UPDATED');
            }
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, deviceId, scopes: updated, socketsClosed: removedAny }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: err.message }));
      }
    });
    return;
  }

  // 2c. Step 11 (S-04): Owner-only one-use destructive confirmation issuance
  if (url.pathname === '/api/security/confirmations' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can issue destructive action confirmations.' }));
      return;
    }
    readJsonBody(req, res, 32 * 1024, (data) => {
      try {
        const action = typeof data.action === 'string' ? data.action.trim() : '';
        if (action === 'auth.revoke_all') {
          const issued = confirmationManager.issue({
            action: 'auth.revoke_all',
            principalKey: 'owner',
            target: '*',
            ttlMs: data.ttlMs,
          });
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: true, ...issued }));
          return;
        }
        if (action === 'agent.destructive_prompt') {
          const sessionId = typeof data.sessionId === 'string' ? data.sessionId.trim() : '';
          const prompt = typeof data.prompt === 'string' ? data.prompt : '';
          if (!sessionId || !prompt) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: 'sessionId and prompt are required for agent.destructive_prompt confirmations.' }));
            return;
          }
          const deviceId = typeof data.deviceId === 'string' && data.deviceId.trim() ? data.deviceId.trim() : null;
          const principalKey = deviceId ? `device:${deviceId}` : 'owner';
          const issued = confirmationManager.issue({
            action: 'agent.destructive_prompt',
            principalKey,
            target: JSON.stringify({ sessionId, promptSha256: sha256Hex(prompt) }),
            ttlMs: data.ttlMs,
          });
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: true, ...issued }));
          return;
        }
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: `Unsupported confirmation action: '${action}'.` }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: err.message }));
      }
    });
    return;
  }

  // 3. Scan for available nearby devices (Step 12: owner-only)
  if (url.pathname === '/api/devices/scan' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can scan nearby devices.' }));
      return;
    }
    const devices = scanAvailableDevices();
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    });
    res.end(JSON.stringify({ devices }));
    return;
  }

  // 3a. Discovered unauthenticated devices (Step 12: owner-only)
  if (url.pathname === '/api/devices/discovered' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can list discovered devices.' }));
      return;
    }
    const devices = scanAvailableDevices();
    for (const client of activeClients) {
      if (!client || client.isLocalDesktop || client.isAuthorized) continue;
      if (!isSocketOpen(client)) continue;
      const cleanIp = client.simulatedRemoteIp || normalizeIp(client.remoteAddress) || '127.0.0.1';
      const devId = client.deviceId || `wifi-companion-${cleanIp}`;
      if (!devices.some((x) => x.id === devId || x.deviceId === devId)) {
        devices.push({
          id: devId,
          deviceId: devId,
          name: sanitizeDeviceName(client.deviceName || 'Mobile Companion (Android)'),
          model: client.deviceModel || `Local Companion (${cleanIp})`,
          cleanIp: cleanIp,
          ipAddress: cleanIp,
          transport: 'wifi',
          rssi: typeof client.rssi === 'number' ? client.rssi : -45,
          isSokoMobile: Boolean(client.isSokoMobile),
          isPaired: false,
          isAuthorized: false,
          requiresPairing: true,
        });
      }
    }
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    });
    res.end(JSON.stringify({ devices }));
    return;
  }

  // 3b. Active pairing PIN query & regeneration (Step 11: owner-only)
  if ((url.pathname === '/api/devices/pending-pin' || url.pathname === '/api/devices/regenerate-pin') && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can regenerate the pairing PIN.' }));
      return;
    }
    activeSasPin = generateRandomPin();
    pendingPairRequests.clear();
    console.log(`[Security] Regenerated active SAS Pairing PIN: ${activeSasPin}`);
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    res.end(JSON.stringify({ pin: activeSasPin }));
    return;
  }

  if (url.pathname === '/api/devices/pending-pin' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can read the pairing PIN.' }));
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    });
    res.end(JSON.stringify({ pin: activeSasPin }));
    return;
  }

  // 3c. Pending pair requests status query (Step 11: owner-only)
  if (url.pathname === '/api/devices/pending-pair' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can view pending pairing requests.' }));
      return;
    }
    const list = Array.from(pendingPairRequests.values()).map((p) => ({
      deviceId: p.deviceId,
      deviceName: p.deviceName,
      model: p.model,
      ip: p.ip,
      pin: p.pin,
      timestamp: p.timestamp,
      verified: true,
    }));
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    res.end(JSON.stringify({ pending: list, count: list.length }));
    return;
  }

  // 4. Manually select and pair device from desktop UI (Step 11: owner-only)
  if (url.pathname === '/api/devices/pair-select' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can approve pairing requests.' }));
      return;
    }
    readJsonBody(req, res, 16 * 1024, (body) => {
      try {
        const deviceId = body.deviceId || `dev-${Date.now()}`;
        const deviceName = body.name || body.deviceName || 'Companion Device';
        const model = body.model || 'Device';
        const transport = body.transport || 'dual';
        const rssi = typeof body.rssi === 'number' ? body.rssi : -50;
        const enteredPin = String(body.pin || '').replace(/\s+/g, '');
        const expectedPin = activeSasPin.replace(/\s+/g, '');

        if (enteredPin && !safeEqualStrings(enteredPin, expectedPin)) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
          res.end(JSON.stringify({ success: false, error: 'PIN_MISMATCH', message: 'PIN mismatch. Please verify the 6-digit PIN.' }));
          return;
        }

        // Verify that the companion device has actually submitted the matching 6-digit PIN!
        let pending = pendingPairRequests.get(deviceId);
        const normBodyIp = normalizeIp(body.ipAddress);
        if (!pending && body.ipAddress) {
          for (const [id, reqInfo] of pendingPairRequests.entries()) {
            const normReqIp = normalizeIp(reqInfo.ip);
            if (normReqIp === normBodyIp || (reqInfo.ip && reqInfo.ip.includes(body.ipAddress))) {
              pending = reqInfo;
              break;
            }
          }
        }
        if (!pending && pendingPairRequests.size === 1) {
          pending = Array.from(pendingPairRequests.values())[0];
        }

        if (!pending) {
          console.warn(`[Security Alert] Rejected unverified pair attempt for ${deviceName} (${deviceId}): Mobile companion has not entered or verified the 6-digit PIN yet.`);
          res.writeHead(400, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
          res.end(JSON.stringify({
            success: false,
            error: 'PIN_NOT_VERIFIED',
            message: `Verification Required: Mobile companion has not entered the 6-digit PIN yet. Please enter "${activeSasPin}" in the Soko mobile companion app first.`,
          }));
          return;
        }

        const finalDeviceId = pending.deviceId || deviceId;
        const finalDeviceName = pending.deviceName || deviceName;
        const finalModel = pending.model || model;
        const token = pending.token || crypto.randomBytes(16).toString('hex');
        pendingPairRequests.delete(pending.deviceId);
        if (deviceId && deviceId !== pending.deviceId) {
          pendingPairRequests.delete(deviceId);
        }

        const prevPrimary = trustedDevices.get(finalDeviceId);
        const prevAlias = deviceId !== finalDeviceId ? trustedDevices.get(deviceId) : null;
        if (prevPrimary) resetDeviceReplayState(prevPrimary);
        if (prevAlias) resetDeviceReplayState(prevAlias);
        const nextEpoch = Math.max(prevPrimary?.replayEpoch || 0, prevAlias?.replayEpoch || 0) + 1;
        const nextSessionKey = pending.sessionKey || crypto.randomBytes(32).toString('hex');

        trustedDevices.set(finalDeviceId, {
          name: finalDeviceName,
          model: finalModel,
          token,
          refreshToken: pending.refreshToken,
          sessionKey: nextSessionKey,
          replayEpoch: nextEpoch,
          expiresAt: pending.expiresAt,
          pairedAt: Date.now(),
        });
        if (deviceId !== finalDeviceId) {
          trustedDevices.set(deviceId, {
            name: finalDeviceName,
            model: finalModel,
            token,
            refreshToken: pending.refreshToken,
            sessionKey: nextSessionKey,
            replayEpoch: nextEpoch,
            expiresAt: pending.expiresAt,
            pairedAt: Date.now(),
          });
        }
        saveTrustStore(trustedDevices);

        // Find companion sockets and authorize
        const normPendingIp = normalizeIp(pending.ip);
        const matchedSockets = new Set();
        if (pending.socket && isSocketOpen(pending.socket)) {
          matchedSockets.add(pending.socket);
        }

        // Only match the socket that actually submitted this pairing request (proven PIN possession),
        // or an already-authorized socket belonging to the exact same finalDeviceId.
        for (const client of activeClients) {
          if (!client.isLocalDesktop && client.isAuthorized && client.deviceId && client.deviceId === finalDeviceId) {
            matchedSockets.add(client);
          }
        }

        for (const companionSocket of matchedSockets) {
          companionSocket.isAuthorized = true;
          companionSocket.deviceId = finalDeviceId;
          companionSocket.deviceName = finalDeviceName;
          companionSocket.token = token;
          companionSocket.envelopeCipher = null;
          companionSocket.cipherSessionKey = null;
          companionSocket.cipherEpoch = null;
          sendWsPacket(companionSocket, {
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'PAIR_CONFIRM',
            payload: {
              status: 'authorized',
              paired: true,
              token,
              refreshToken: pending.refreshToken,
              sessionKey: nextSessionKey,
              expiresAt: pending.expiresAt,
              certFingerprint: tlsEngine.getFingerprint(),
              deviceId: finalDeviceId,
              isAuthorized: true,
            },
          });
        }

        const primarySocket = Array.from(matchedSockets)[0] || null;
        pairedDevice = {
          id: finalDeviceId,
          name: finalDeviceName,
          model: finalModel,
          rssi,
          pingMs: 12,
          transport,
          batteryLevel: 95,
          lastSeen: Date.now(),
          isAuthorized: true,
          ipAddress: body.ipAddress || (primarySocket && primarySocket.remoteAddress),
        };

        console.log(`[Security] Mobile companion successfully verified and paired: ${finalDeviceName} (${finalDeviceId})`);

        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'BRIDGE_STATUS',
          payload: {
            status: 'online',
            service: 'Soko Connection Bridge',
            version: appVersion,
            pairedDevice,
            requiresPairing: false,
            certFingerprint: tlsEngine.getFingerprint(),
            tlsEnabled: true,
          },
        });

        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*',
        });
        res.end(JSON.stringify({ success: true, status: 'paired', pairedDevice, token }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
        res.end(JSON.stringify({ success: false, error: err.message }));
      }
    });
    return;
  }

  // 5. Unpair active device from desktop (Step 11: owner-only + immediate socket close)
  if (url.pathname === '/api/devices/unpair' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can unpair all devices.' }));
      return;
    }
    let bodyStr = '';
    req.on('data', (chunk) => (bodyStr += chunk));
    req.on('end', () => {
      let body = {};
      try { body = JSON.parse(bodyStr || '{}'); } catch {}
      const targetDevId = body.deviceId || (pairedDevice && pairedDevice.id) || null;
      pairedDevice = null;
      clearAllReplayState();
      trustedDevices.clear();
      saveTrustStore(trustedDevices);
      console.log('[Security] Desktop unpaired and cleared trust store.');

      revokeAllDeviceSockets({ deviceId: targetDevId, reason: 'Disconnected and forgotten by desktop' }, 4001, 'DEVICE_UNPAIRED');

      const unlinkedDiscovered = getDiscoveredUnpairedDevices();
      broadcastPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'BRIDGE_STATUS',
        payload: {
          status: 'online',
          service: 'Soko Connection Bridge',
          version: appVersion,
          pairedDevice: null,
          requiresPairing: true,
          discoveredDevice: unlinkedDiscovered[0] || null,
          discoveredDevices: unlinkedDiscovered,
          remoteFeatures: getPublicRemoteFeaturesSummary(),
        },
      });

      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
      });
      res.end(JSON.stringify({ success: true, status: 'unpaired', deviceId: targetDevId }));
    });
    return;
  }

  // 6. Native AI Token Stats endpoint (Step 11: telemetry.read scope)
  if (url.pathname === '/api/tokens' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(resolveHttpAuthorizedOwner(req), 'telemetry.read')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'SCOPE_DENIED', error: "Missing required scope 'telemetry.read'." }));
      return;
    }
    const stats = scanNativeTokenUsage();
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    });
    res.end(JSON.stringify(stats));
    return;
  }

  // 7. Live CLI Agent Activity endpoint (Step 11: agent.read scope)
  if (url.pathname === '/api/agent-activity' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(resolveHttpAuthorizedOwner(req), 'agent.read')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'SCOPE_DENIED', error: "Missing required scope 'agent.read'." }));
      return;
    }
    const activity = checkActiveAgentActivity();
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    });
    res.end(JSON.stringify(activity));
    return;
  }

  // 7b. Live Multi-Session Agent Registry endpoint (Step 11: agent.read scope)
  if (url.pathname === '/api/agent-sessions' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(resolveHttpAuthorizedOwner(req), 'agent.read')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'SCOPE_DENIED', error: "Missing required scope 'agent.read'." }));
      return;
    }
    const activity = checkActiveAgentActivity();
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    });
    res.end(JSON.stringify({
      success: true,
      activeCount: activity.activeCount || 0,
      primary: activity,
      sessions: activity.activeSessions || [],
    }));
    return;
  }

  // 8. Simulate / Test CLI Agent Activity endpoint (Step 11: owner-only)
  if (url.pathname === '/api/agent-activity/simulate' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can simulate agent activity.' }));
      return;
    }
    readJsonBody(req, res, 32 * 1024, (body) => {
      simulateAgent(body.agent, body.detail, body.durationMs);
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
      });
      res.end(JSON.stringify({ success: true, activity: checkActiveAgentActivity() }));
    });
    return;
  }

  // Pair Request endpoint (Direct HTTP Pairing & Verification)
  if (url.pathname === '/api/pair' && req.method === 'POST') {
    const clientIp = req.socket.remoteAddress;

    // Rate limiting defense check
    const rateCheck = rateLimiter.checkLimit(clientIp);
    if (!rateCheck.allowed) {
      console.warn(`[Security Alert] Blocked rate-limited HTTP pair request from ${clientIp} (retryAfter: ${rateCheck.retryAfter}s)`);
      res.writeHead(429, {
        'Content-Type': 'application/json',
        'Retry-After': String(rateCheck.retryAfter),
      });
      res.end(
        JSON.stringify({
          status: 'rejected',
          error: rateCheck.reason,
          retryAfter: rateCheck.retryAfter,
          message: rateCheck.reason === 'IP_BLOCKED'
            ? `IP temporarily blocked due to excessive failed PIN attempts. Retry in ${rateCheck.retryAfter}s.`
            : `Too many failed attempts. Rate limited. Retry in ${rateCheck.retryAfter}s.`,
        })
      );
      return;
    }

    readJsonBody(req, res, 16 * 1024, (body) => {
      try {
        const deviceId = body.deviceId || `dev-${Date.now()}`;
        const enteredPin = String(body.pin || '').replace(/\s+/g, '');
        const expectedPin = activeSasPin.replace(/\s+/g, '');

        if (!enteredPin || !safeEqualStrings(enteredPin, expectedPin)) {
          const failResult = rateLimiter.recordFailure(clientIp);
          console.warn(`[Security HTTP] Unauthorized pair attempt from ${clientIp}. Entered: "${enteredPin}", Expected: "${expectedPin}" (Attempts: ${failResult.attempts})`);

          if (failResult.shouldRegeneratePin) {
            activeSasPin = generateRandomPin();
            console.log(`[Security] Active SAS Pairing PIN automatically regenerated: ${activeSasPin}`);
            broadcastPacket({
              magic: 'SK',
              version: 1,
              packetId: Date.now(),
              timestamp: Date.now(),
              packetType: 'PIN_UPDATED',
              payload: { pin: activeSasPin },
            });
          }

          res.writeHead(400, {
            'Content-Type': 'application/json',
          });
          res.end(
            JSON.stringify({
              status: 'rejected',
              error: 'PIN_MISMATCH',
              message: `PIN mismatch. Entered PIN "${enteredPin}" does not match active Desktop PIN.`,
              attempts: failResult.attempts,
              retryAfter: failResult.retryAfter,
            })
          );
          return;
        }

        rateLimiter.recordSuccess(clientIp);
        const tokenPair = tokenManager.createTokenPair();
        const reqIp = normalizeIp(req.socket.remoteAddress);
        let companionSocket = null;
        for (const client of activeClients) {
          if (!client.isLocalDesktop) {
            const cIp = normalizeIp(client.remoteAddress);
            if (
              (client.deviceId && client.deviceId === deviceId) ||
              (reqIp && cIp && cIp === reqIp)
            ) {
              client.deviceId = deviceId;
              client.deviceName = body.deviceName || 'Mobile Companion (Android)';
              companionSocket = client;
              break;
            }
          }
        }
        if (!companionSocket) {
          const remoteClients = Array.from(activeClients).filter((c) => !c.isLocalDesktop);
          if (remoteClients.length === 1) {
            remoteClients[0].deviceId = deviceId;
            remoteClients[0].deviceName = body.deviceName || 'Mobile Companion (Android)';
            companionSocket = remoteClients[0];
          }
        }

        const sessionKey = crypto.randomBytes(32).toString('hex');
        const pollToken = issuePairPollToken(deviceId, req.socket.remoteAddress);
        const pendingInfo = {
          socket: companionSocket,
          deviceId,
          deviceName: body.deviceName || 'Mobile Companion (Android)',
          model: body.model || 'Android Phone',
          pin: body.pin || activeSasPin,
          token: tokenPair.token,
          refreshToken: tokenPair.refreshToken,
          sessionKey,
          expiresAt: tokenPair.expiresAt,
          timestamp: Date.now(),
          ip: req.socket.remoteAddress,
        };

        pendingPairRequests.set(deviceId, pendingInfo);
        console.log(`[Security HTTP] PIN verified for ${pendingInfo.deviceName}. Awaiting human approval on desktop HUD...`);

        // Dispatch approval card to desktop Dynamic Island (owner-only via isClientAllowedBroadcast)
        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'PAIR_REQUEST_PENDING',
          payload: {
            deviceId,
            deviceName: pendingInfo.deviceName,
            model: pendingInfo.model,
            pin: pendingInfo.pin,
            ip: req.socket.remoteAddress,
            verified: true,
          },
        });

        res.writeHead(200, {
          'Content-Type': 'application/json',
        });
        res.end(
          JSON.stringify({
            status: 'pending',
            message: 'PIN verified. Waiting for approval on desktop Dynamic Island.',
            deviceId,
            pollToken,
          })
        );
      } catch (err) {
        res.writeHead(500, {
          'Content-Type': 'application/json',
        });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }

  // Check Pair Status endpoint (Step 12: rate-limited; NEVER returns credentials to unauthenticated deviceId polls)
  if (url.pathname === '/api/pair/status' && req.method === 'GET') {
    const psIp = normalizeIp(req.socket.remoteAddress);
    const psLimit = pairStatusLimiter.consume(psIp);
    if (!psLimit.allowed && !(psIp === '127.0.0.1' && !req.headers['x-simulate-remote-ip'])) {
      res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': String(psLimit.retryAfter) });
      res.end(JSON.stringify({ error: 'RATE_LIMITED', retryAfter: psLimit.retryAfter }));
      return;
    }
    const deviceId = url.searchParams.get('deviceId');
    const presentedPollToken = req.headers['x-soko-poll-token'] || url.searchParams.get('pollToken') || '';
    const isLocalLoopback = (req.socket.remoteAddress === '127.0.0.1' || req.socket.remoteAddress === '::1' || req.socket.remoteAddress === '::ffff:127.0.0.1')
      && !req.headers['x-simulate-remote-ip'];
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-cache, no-store, must-revalidate',
    });
    if (deviceId && trustedDevices.has(deviceId)) {
      const canReceiveCreds = isLocalLoopback || consumePairPollToken(deviceId, presentedPollToken, req.socket.remoteAddress);
      if (!canReceiveCreds) {
        res.end(JSON.stringify({ status: 'paired' }));
        return;
      }
      const record = trustedDevices.get(deviceId);
      res.end(
        JSON.stringify({
          status: 'paired',
          token: record.token,
          refreshToken: record.refreshToken,
          expiresAt: record.expiresAt,
          certFingerprint: tlsEngine.getFingerprint(),
          sessionKey: record.sessionKey,
        })
      );
    } else if (deviceId && pendingPairRequests.has(deviceId)) {
      res.end(JSON.stringify({ status: 'pending' }));
    } else {
      res.end(JSON.stringify({ status: 'unpaired' }));
    }
    return;
  }

  // Automated Token Refresh endpoint (Step 12: bounded body + rate-limited + auth.refresh scope)
  if ((url.pathname === '/api/auth/refresh' || url.pathname === '/api/pair/refresh') && req.method === 'POST') {
    const refreshIp = req.socket.remoteAddress;
    const rl = authRefreshRateLimiter.checkLimit(refreshIp);
    if (!rl.allowed) {
      res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': String(rl.retryAfter) });
      res.end(JSON.stringify({ success: false, error: 'RATE_LIMITED', retryAfter: rl.retryAfter }));
      return;
    }
    readJsonBody(req, res, 16 * 1024, (body) => {
      const refreshToken = body.refreshToken || (req.headers['authorization'] || '').replace(/^Bearer\s+/, '').trim();
      const deviceId = body.deviceId;
      const burstKey = deviceId ? `device:${deviceId}` : `ip:${normalizeIp(refreshIp)}`;
      const burst = refreshBurstLimiter.consume(burstKey);
      if (!burst.allowed) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': String(burst.retryAfter) });
        res.end(JSON.stringify({ success: false, error: 'RATE_LIMITED', retryAfter: burst.retryAfter }));
        return;
      }
      const result = tokenManager.rotateToken(refreshToken, deviceId);
      if (result.success) {
        authRefreshRateLimiter.recordSuccess(refreshIp);
        console.log(`[Security] Successfully rotated Bearer token via HTTP refresh for device ${result.deviceId}`);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(result));
      } else {
        if (result.error === 'SCOPE_DENIED') {
          sendScopeDeniedHttp(res, 'auth.refresh');
          return;
        }
        authRefreshRateLimiter.recordFailure(refreshIp);
        console.warn(`[Security Alert] Rejected invalid token refresh attempt: ${result.error}`);
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(result));
      }
    });
    return;
  }

  // Revoke All Sessions endpoint (Step 11: owner-only + one-use confirmation + immediate socket close)
  if ((url.pathname === '/api/auth/revoke-all' || url.pathname === '/api/devices/revoke-all') && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can revoke all sessions.' }));
      return;
    }

    readJsonBody(req, res, 32 * 1024, (data) => {
      const confirmId = data.confirmationId || req.headers['x-soko-confirmation'];
      const confirmResult = confirmationManager.consume({
        confirmationId: confirmId,
        action: 'auth.revoke_all',
        principalKey: 'owner',
        target: '*',
      });
      if (!confirmResult.ok) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          success: false,
          code: confirmResult.code,
          error: 'Valid one-use desktop confirmation required to revoke all sessions.',
        }));
        return;
      }

      const count = tokenManager.revokeAllSessions();
      clearAllReplayState();
      revokeAllDeviceSockets({ reason: 'All active sessions have been revoked by administrator' }, 4001, 'ALL_SESSIONS_REVOKED');

      pairedDevice = null;
      activeSasPin = generateRandomPin();
      pendingPairRequests.clear();

      broadcastPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'PIN_UPDATED',
        payload: { pin: activeSasPin },
      });

      broadcastPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'BRIDGE_STATUS',
        payload: {
          status: 'online',
          service: 'Soko Connection Bridge',
          version: appVersion,
          pairedDevice: null,
          requiresPairing: true,
          certFingerprint: tlsEngine.getFingerprint(),
          tlsEnabled: true,
          remoteFeatures: getPublicRemoteFeaturesSummary(),
        },
      });

      console.log(`[Security] Revoked all paired sessions (${count} total) via HTTP request. PIN refreshed.`);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: true, revokedCount: count }));
    });
    return;
  }

  // Unpair device endpoint (Step 11: owner or self-only + immediate socket close)
  if (url.pathname === '/api/unpair' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner) {
      rejectUnauthorized(res, req);
      return;
    }
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      try {
        const data = body ? JSON.parse(body) : {};
        const requestedDeviceId = data.deviceId || null;
        if (!owner.isLoopback && requestedDeviceId && requestedDeviceId !== owner.deviceId) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, code: 'FORBIDDEN', error: 'Devices can only unpair themselves.' }));
          return;
        }
        const deviceId = owner.isLoopback ? requestedDeviceId : owner.deviceId;
        const aliasIds = deviceId ? getDeviceAliasIds(deviceId) : new Set();

        if (deviceId && trustedDevices.has(deviceId)) {
          deleteTrustedDeviceAndAliases(deviceId);
          saveTrustStore(trustedDevices);
          console.log(`[Security] Device unpaired via HTTP: ${deviceId}`);
        }
        if (pairedDevice && (!deviceId || aliasIds.has(pairedDevice.id))) {
          pairedDevice = null;
        }

        if (owner.isLoopback && !deviceId) {
          revokeAllDeviceSockets({ reason: 'Device unpaired via HTTP request' }, 4001, 'DEVICE_UNPAIRED');
        } else {
          revokeDeviceSockets(aliasIds, { reason: 'Device unpaired via HTTP request' }, 4001, 'DEVICE_UNPAIRED');
        }

        const remainingDiscovered = getDiscoveredUnpairedDevices();
        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'BRIDGE_STATUS',
          payload: {
            status: 'online',
            service: 'Soko Connection Bridge',
            version: appVersion,
            pairedDevice: pairedDevice && pairedDevice.isAuthorized ? pairedDevice : null,
            requiresPairing: !pairedDevice || !pairedDevice.isAuthorized,
            discoveredDevice: remainingDiscovered[0] || null,
            discoveredDevices: remainingDiscovered,
            certFingerprint: tlsEngine.getFingerprint(),
            tlsEnabled: true,
            remoteFeatures: getPublicRemoteFeaturesSummary(),
          },
        });

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, unpaired: deviceId }));
      } catch (e) {
        res.writeHead(400, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
        res.end(JSON.stringify({ error: e.message }));
      }
    });
    return;
  }

  // 3. Push incoming notification from phone (Step 12: notify.write scope + bounded body + rate limit + anti-spoof)
  if (url.pathname === '/api/notify' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!isRemoteScopeAllowed(owner, 'notify.write')) {
      sendScopeDeniedHttp(res, 'notify.write');
      return;
    }
    if (!checkRemoteMutationRate(owner, req, res)) return;
    readJsonBody(req, res, 32 * 1024, (data) => {
      const pkg = data.packageName || data.package_name || 'com.soko.app';
      if (!owner.isLoopback && pkg === 'com.soko.cli') {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, code: 'SPOOFED_PACKAGE', error: 'Remote devices cannot impersonate com.soko.cli notifications.' }));
        return;
      }
      const packet = {
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'NOTIFICATION_POST',
        payload: {
          id: data.id || `notif-${Date.now()}`,
          appName: data.appName || data.app_name || 'Messages',
          packageName: pkg,
          title: data.title || 'Mobile Notification',
          body: data.body || '',
          priority: data.priority || (data.isImportant ? 'high' : 'normal'),
          isImportant: Boolean(data.isImportant || data.important || data.priority === 'high' || data.priority === 'urgent'),
          timestamp: Date.now(),
        },
      };

      if (pairedDevice) {
        pairedDevice.lastSeen = Date.now();
      }

      broadcastPacket(packet);
      console.log(`[Bridge HTTP] Mirrored notification: [${packet.payload.appName}] ${packet.payload.title}`);

      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ success: true, packetId: packet.packetId }));
    });
    return;
  }

  // 4. Trigger remote CLI command from phone or desktop (Step 11: toggle + cli.read scope + no arbitrary args)
  if (url.pathname === '/api/cli' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!owner.isLoopback && !remoteFeatures.remoteCliEnabled) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'FEATURE_DISABLED', error: 'Remote CLI is disabled in desktop security settings.' }));
      return;
    }
    if (!isRemoteScopeAllowed(owner, 'cli.read')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'SCOPE_DENIED', error: "Missing required scope 'cli.read'." }));
      return;
    }

    readJsonBody(req, res, 32 * 1024, (data) => {
      if (
        Object.prototype.hasOwnProperty.call(data, 'args') ||
        Object.prototype.hasOwnProperty.call(data, 'argv') ||
        Object.prototype.hasOwnProperty.call(data, 'flags') ||
        Object.prototype.hasOwnProperty.call(data, 'params')
      ) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, code: 'CLI_ARGS_REJECTED', error: 'Arbitrary CLI arguments are not permitted.' }));
        return;
      }
      const command = data.command || 'status';

      executeWhitelistedCli(command, (statusCode, result) => {
        res.writeHead(statusCode, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(result));
      });
    });
    return;
  }

  // 4b. Discover active agent sessions (Step 11: remote requires agent.read scope)
  if (url.pathname === '/api/agent/sessions' && (req.method === 'GET' || req.method === 'POST')) {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!isRemoteScopeAllowed(owner, 'agent.read')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'SCOPE_DENIED', error: "Missing required scope 'agent.read'." }));
      return;
    }
    const sessions = agentSessionManager ? agentSessionManager.discoverSessions() : [];
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    res.end(JSON.stringify({ success: true, sessions }));
    return;
  }

  // 4c. Fetch agent transcript turns (Step 11: remote requires agent.read scope)
  if (url.pathname === '/api/agent/transcript' && (req.method === 'GET' || req.method === 'POST')) {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!isRemoteScopeAllowed(owner, 'agent.read')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'SCOPE_DENIED', error: "Missing required scope 'agent.read'." }));
      return;
    }

    const respondWithTranscript = (bodySessionId) => {
      const sessionId = bodySessionId || url.searchParams.get('sessionId') || currentAgentActivity.sessionId;
      if (!agentSessionManager || !sessionId) {
        res.writeHead(404, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
        res.end(JSON.stringify({ success: false, error: 'No active session found.' }));
        return;
      }
      const data = agentSessionManager.getTranscriptHistory(sessionId);
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify(data));
    };

    if (req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        try {
          const parsed = body ? JSON.parse(body) : {};
          respondWithTranscript(parsed.sessionId);
        } catch {
          respondWithTranscript(null);
        }
      });
    } else {
      respondWithTranscript(null);
    }
    return;
  }

  // 4d. Dispatch user prompt turn to agent (Step 11: toggle + agent.prompt scope + approved workspaces + destructive confirmation)
  if (url.pathname === '/api/agent/prompt' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!owner.isLoopback && !remoteFeatures.remoteAgentDispatchEnabled) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'FEATURE_DISABLED', error: 'Remote agent dispatch is disabled in desktop security settings.' }));
      return;
    }
    if (!isRemoteScopeAllowed(owner, 'agent.prompt')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'SCOPE_DENIED', error: "Missing required scope 'agent.prompt'." }));
      return;
    }
    readJsonBody(req, res, 64 * 1024, (data) => {
      const sessionId = data.sessionId || currentAgentActivity.sessionId;
      const prompt = data.prompt;
      if (!agentSessionManager || !sessionId || !prompt || typeof prompt !== 'string') {
        res.writeHead(400, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
        res.end(JSON.stringify({ success: false, error: 'Session ID and prompt are required.' }));
        return;
      }
      if (!owner.isLoopback && isDestructivePrompt(prompt)) {
        const confirmId = data.confirmationId || req.headers['x-soko-confirmation'];
        const confirmResult = confirmationManager.consume({
          confirmationId: confirmId,
          action: 'agent.destructive_prompt',
          principalKey: owner.deviceKey,
          target: JSON.stringify({ sessionId, promptSha256: sha256Hex(prompt) }),
        });
        if (!confirmResult.ok) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            success: false,
            code: confirmResult.code,
            error: 'Destructive remote prompt requires a valid one-use desktop confirmation.',
          }));
          return;
        }
      }

      const dispatchOpts = owner.isLoopback ? {} : { approvedWorkspaces: remoteFeatures.approvedWorkspaces };
      agentSessionManager.dispatchPrompt(sessionId, prompt, dispatchOpts)
        .then((result) => {
          res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
          res.end(JSON.stringify(result));
          broadcastAgentActivity();
        })
        .catch((err) => {
          const code = err.code === 'WORKSPACE_NOT_APPROVED' ? 403 : 500;
          res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
          res.end(JSON.stringify({ success: false, ...(err.code ? { code: err.code } : {}), error: err.message }));
        });
    });
    return;
  }

  // 5. Trigger high-speed file transfer (Step 12: files.write scope + bounded body)
  if (url.pathname === '/api/transfer' && req.method === 'POST') {
    if (!isAuthorized) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(owner, 'files.write')) {
      sendScopeDeniedHttp(res, 'files.write');
      return;
    }
    readJsonBody(req, res, 16 * 1024, (data) => {
      const filename = data.filename || 'soko-v1.0.0-release.apk';
      if (!startSimulatedTransfer(filename, owner.deviceKey, owner.isLoopback)) {
        res.writeHead(409, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Another transfer is currently in progress.', code: 'TRANSFER_BUSY' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: true, filename }));
    });
    return;
  }

  // 6. Cancel file transfer endpoint (Step 10/12: files.write own or files.manage)
  if (url.pathname === '/api/transfer/cancel' && req.method === 'POST') {
    if (!isAuthorized) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(owner, 'files.write') && !isRemoteScopeAllowed(owner, 'files.manage')) {
      sendScopeDeniedHttp(res, 'files.write');
      return;
    }
    let body = '';
    let bodyTooLarge = false;
    req.on('data', (chunk) => {
      if (body.length + chunk.length > 8192) {
        bodyTooLarge = true;
        return;
      }
      body += chunk.toString('utf8');
    });
    req.on('end', () => {
      if (bodyTooLarge) {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Cancel request body too large.' }));
        return;
      }
      let data = {};
      if (body.trim()) {
        try {
          data = JSON.parse(body);
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON body.' }));
          return;
        }
      }
      const reqId = (data && (data.transferId || data.id)) || url.searchParams.get('transferId') || url.searchParams.get('id') || null;
      const reason = (data && typeof data.reason === 'string' && data.reason.trim())
        ? data.reason.trim().slice(0, 200)
        : 'Cancelled via REST API';
      const result = cancelTransferForOwner(owner, reqId, reason, true);
      if (!result.ok) {
        res.writeHead(result.status || 400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          success: false,
          error: result.error,
          code: result.code,
          ...(result.activeTransferIds ? { activeTransferIds: result.activeTransferIds } : {}),
        }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: true, status: 'cancelled', id: result.id, cancelled: result.cancelled }));
    });
    return;
  }

  // 7. Retry file transfer endpoint (Step 12: files.write scope)
  if (url.pathname === '/api/transfer/retry' && req.method === 'POST') {
    if (!isAuthorized) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(owner, 'files.write')) {
      sendScopeDeniedHttp(res, 'files.write');
      return;
    }
    if (!startSimulatedTransfer('soko-v1.0.0-release.apk', owner.deviceKey, owner.isLoopback)) {
      res.writeHead(409, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Another transfer is currently in progress.', code: 'TRANSFER_BUSY' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ success: true, status: 'active' }));
    return;
  }

  // 8. Real file binary upload (Step 09/10/12: files.write scope + isolated per-transfer state)
  if (url.pathname === '/api/upload' && (req.method === 'POST' || req.method === 'PUT')) {
    if (!isAuthorized) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(owner, 'files.write')) {
      sendScopeDeniedHttp(res, 'files.write');
      return;
    }

    const rawFilename = url.searchParams.get('filename') || `transfer-${Date.now()}.bin`;
    const pathInfo = sanitizeAndResolveUploadPath(rawFilename);
    if (!pathInfo) {
      console.warn(`[Security Alert] Path traversal or invalid filename rejected: ${rawFilename}`);
      sendUploadError(req, res, 400, 'INVALID_FILENAME', 'Security violation: Path traversal or invalid filename rejected.');
      return;
    }

    // Validate optional SHA-256 before consuming bandwidth or disk
    const shaCheck = validateUploadSha256(req, url);
    if (!shaCheck.ok) {
      sendUploadError(req, res, shaCheck.status, shaCheck.code, shaCheck.error);
      return;
    }

    // Strictly validate Content-Length and reject chunked / conflicting / oversized uploads
    const lengthCheck = parseStrictContentLength(req, UPLOAD_POLICY.maxUploadBytes);
    if (!lengthCheck.ok) {
      sendUploadError(req, res, lengthCheck.status, lengthCheck.code, lengthCheck.error);
      return;
    }

    const expectedLength = lengthCheck.length;
    const clientSha256 = shaCheck.sha256;
    const deviceKey = owner.deviceKey;

    // Atomic synchronous admission check (concurrency 1/device, 4/global + daily UTC quota)
    const admission = uploadAdmission.tryReserve(deviceKey, expectedLength);
    if (!admission.ok) {
      sendUploadError(req, res, admission.status, admission.code, admission.error);
      return;
    }
    const reservation = admission.reservation;

    // Prevent colliding with an active simulated transfer (real uploads run concurrently across distinct devices)
    if (activeTransferSession.timer) {
      uploadAdmission.release(reservation);
      sendUploadError(req, res, 409, 'TRANSFER_BUSY', 'A simulated transfer is currently in progress. Please wait and retry.');
      return;
    }

    const { cleanFilename } = pathInfo;
    const transferId = `upload-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`;

    let tempInfo;
    try {
      tempInfo = openUniqueTempFile(TRANSFERS_DIR, transferId);
    } catch (openErr) {
      uploadAdmission.release(reservation);
      const isDiskFull = openErr && openErr.code === 'ENOSPC';
      sendUploadError(
        req,
        res,
        isDiskFull ? 507 : 500,
        isDiskFull ? 'DISK_FULL' : (openErr && openErr.code === 'UNSAFE_TRANSFERS_DIR' ? 'UNSAFE_TRANSFERS_DIR' : 'WRITE_OPEN_FAILED'),
        isDiskFull ? 'Insufficient storage space for upload.' : `Failed to open transfer buffer: ${openErr.message}`
      );
      return;
    }

    const { partPath, writeStream } = tempInfo;
    const hash = crypto.createHash('sha256');
    const startedAtNs = process.hrtime.bigint();
    let receivedBytes = 0;
    let lastBroadcastTime = 0;
    let settled = false;
    let backpressured = false;
    let idleTimer = null;

    const uploadEntry = {
      id: transferId,
      ownerKey: owner.deviceKey,
      isLoopbackOwner: owner.isLoopback,
      deviceId: owner.deviceId,
      filename: cleanFilename,
      partPath,
      writeStream,
      totalBytes: expectedLength,
      bytesTransferred: 0,
      cancel: (reason, broadcast) => {
        settle('cancelled', {
          status: 499,
          code: 'UPLOAD_CANCELLED',
          error: reason || 'Cancelled by user',
          broadcast,
        });
      },
    };
    activeUploads.set(transferId, uploadEntry);

    const clearIdleTimer = () => {
      if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = null;
      }
    };

    const resetIdleTimer = () => {
      clearIdleTimer();
      if (settled || backpressured) return;
      idleTimer = setTimeout(() => {
        settle('error', {
          status: 408,
          code: 'UPLOAD_IDLE_TIMEOUT',
          error: 'Upload timed out due to inactivity.',
        });
      }, UPLOAD_POLICY.idleTimeoutMs);
      if (typeof idleTimer.unref === 'function') idleTimer.unref();
    };

    const computeSpeed = () => {
      const elapsedSec = Math.max(0.001, Number(process.hrtime.bigint() - startedAtNs) / 1e9);
      return Math.round(receivedBytes / elapsedSec);
    };

    const detachListeners = () => {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('aborted', onAborted);
      req.removeListener('error', onReqError);
      req.removeListener('close', onReqClose);
      res.removeListener('close', onResClose);
      writeStream.removeListener('drain', onDrain);
      writeStream.removeListener('error', onWriteError);
      writeStream.on('error', () => {});
    };

    const settle = (outcome, info = {}) => {
      if (settled) return;
      settled = true;
      clearIdleTimer();
      detachListeners();
      activeUploads.delete(transferId);

      if (outcome === 'success') {
        uploadAdmission.commit(reservation);
        const savedFilename = info.finalFilename || cleanFilename;
        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'FILE_COMPLETED',
          payload: {
            id: transferId,
            filename: savedFilename,
            requestedFilename: cleanFilename,
            collided: Boolean(info.collided),
            bytesDownloaded: receivedBytes,
            totalBytes: receivedBytes,
            speedBytesPerSec: 0,
            percentage: 100,
            sha256: info.sha256,
            status: 'completed',
          },
        });
        if (!res.headersSent && !res.destroyed) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              success: true,
              id: transferId,
              filename: savedFilename,
              requestedFilename: cleanFilename,
              collided: Boolean(info.collided),
              bytes: receivedBytes,
              sha256: info.sha256,
            })
          );
        }
        return;
      }

      uploadAdmission.release(reservation);
      try { writeStream.destroy(); } catch {}
      try {
        if (fs.existsSync(partPath)) fs.unlinkSync(partPath);
      } catch {}

      const isCancel = outcome === 'cancelled' || outcome === 'abort';
      if (info.broadcast !== false) {
        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: isCancel ? 'FILE_CANCEL' : 'FILE_FAILED',
          payload: {
            id: transferId,
            filename: cleanFilename,
            bytesDownloaded: receivedBytes,
            totalBytes: expectedLength,
            speedBytesPerSec: 0,
            percentage: 0,
            status: isCancel ? 'cancelled' : 'failed',
            error: info.error || (isCancel ? 'Upload cancelled' : 'Upload failed'),
          },
        });
      }

      if (!isCancel) {
        sendUploadError(req, res, info.status || 400, info.code || 'UPLOAD_FAILED', info.error || 'Upload failed.');
      } else if (!res.headersSent && !res.destroyed) {
        sendUploadError(req, res, info.status || 499, info.code || 'UPLOAD_CANCELLED', info.error || 'Upload cancelled.');
      } else {
        try { req.destroy(); } catch {}
      }
    };

    const onDrain = () => {
      if (settled) return;
      backpressured = false;
      resetIdleTimer();
      req.resume();
    };

    const onWriteError = (err) => {
      if (settled) return;
      const isDiskFull = err && err.code === 'ENOSPC';
      console.error('[Bridge Upload Write Error]', err && err.message ? err.message : err);
      settle('error', {
        status: isDiskFull ? 507 : 500,
        code: isDiskFull ? 'DISK_FULL' : 'WRITE_ERROR',
        error: isDiskFull ? 'Insufficient storage space for upload.' : 'Failed to write upload buffer.',
      });
    };

    const onAborted = () => settle('abort', { error: 'Client aborted upload' });
    const onReqError = (err) => settle('abort', { error: err ? err.message : 'Upload stream error' });
    const onReqClose = () => {
      if (!req.complete) settle('abort', { error: 'Upload connection closed prematurely' });
    };
    const onResClose = () => {
      if (!res.writableEnded) settle('abort', { error: 'Upload response connection closed prematurely' });
    };

    const onData = (chunk) => {
      if (settled) return;
      const nextBytes = receivedBytes + chunk.length;
      if (nextBytes > UPLOAD_POLICY.maxUploadBytes) {
        settle('error', {
          status: 413,
          code: 'UPLOAD_TOO_LARGE',
          error: `Upload exceeds maximum allowed size of ${UPLOAD_POLICY.maxUploadBytes} bytes.`,
        });
        return;
      }
      if (nextBytes > expectedLength) {
        settle('error', {
          status: 400,
          code: 'CONTENT_LENGTH_MISMATCH',
          error: 'Received more bytes than declared in Content-Length.',
        });
        return;
      }

      receivedBytes = nextBytes;
      uploadEntry.bytesTransferred = receivedBytes;
      hash.update(chunk);

      const canContinue = writeStream.write(chunk);
      if (!canContinue) {
        if (!backpressured) {
          backpressured = true;
          clearIdleTimer();
          req.pause();
          writeStream.once('drain', onDrain);
        }
      } else {
        resetIdleTimer();
      }

      const now = Date.now();
      if (now - lastBroadcastTime > 200) {
        lastBroadcastTime = now;
        const pct = expectedLength === 0 ? 0 : Math.min(99, Math.round((receivedBytes / expectedLength) * 100));
        broadcastPacket({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'FILE_PROGRESS',
          payload: {
            id: transferId,
            filename: cleanFilename,
            bytesDownloaded: receivedBytes,
            totalBytes: expectedLength,
            speedBytesPerSec: computeSpeed(),
            percentage: pct,
            status: 'active',
          },
        });
      }
    };

    const onEnd = () => {
      if (settled) return;
      clearIdleTimer();
      writeStream.removeListener('drain', onDrain);
      backpressured = false;

      if (receivedBytes < expectedLength) {
        settle('error', {
          status: 400,
          code: 'INCOMPLETE_UPLOAD',
          error: `Upload ended prematurely: received ${receivedBytes} of ${expectedLength} declared bytes.`,
        });
        return;
      }

      writeStream.end((endErr) => {
        if (settled) return;
        if (endErr || writeStream.errored || writeStream.destroyed) {
          onWriteError(endErr || writeStream.errored || new Error('Write stream closed unexpectedly'));
          return;
        }
        const computedSha256 = hash.digest('hex');

        // Constant-time SHA-256 verification (single FILE_FAILED broadcast, no clobbering FILE_CANCEL)
        if (clientSha256 && !compareSha256TimingSafe(clientSha256, computedSha256)) {
          console.warn(`[Security Alert] SHA-256 checksum mismatch for ${cleanFilename}`);
          settle('error', {
            status: 400,
            code: 'CHECKSUM_MISMATCH',
            error: 'Integrity violation: SHA-256 checksum mismatch. File rejected.',
          });
          return;
        }

        // Race-safe, no-overwrite, symlink-safe finalization (never auto-opens; mode 0o644)
        try {
          const published = finalizeUploadedFileSafe(partPath, TRANSFERS_DIR, cleanFilename);
          console.log(`[Bridge Upload] Successfully saved: ${published.finalPath} (${receivedBytes} bytes, SHA-256: ${computedSha256.slice(0, 12)}...)`);
          settle('success', {
            sha256: computedSha256,
            finalFilename: published.finalFilename,
            collided: published.collided,
          });
        } catch (e) {
          console.error('[Bridge Upload Finalize Error]', e);
          const isDiskFull = e && e.code === 'ENOSPC';
          settle('error', {
            status: isDiskFull ? 507 : 500,
            code: isDiskFull ? 'DISK_FULL' : 'FINALIZE_FAILED',
            error: e.message,
          });
        }
      });
    };

    writeStream.on('error', onWriteError);
    req.on('aborted', onAborted);
    req.on('error', onReqError);
    req.on('close', onReqClose);
    res.on('close', onResClose);

    console.log(`[Bridge Upload] Receiving file: ${cleanFilename} (${expectedLength} bytes, id: ${transferId}, sandbox verified)`);
    broadcastPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'FILE_OFFER',
      payload: {
        id: transferId,
        filename: cleanFilename,
        bytesDownloaded: 0,
        totalBytes: expectedLength,
        speedBytesPerSec: 0,
        percentage: 0,
        status: 'active',
      },
    });

    if (options && options.isExpectContinue && !res.headersSent && !res.destroyed) {
      res.writeContinue();
    }

    resetIdleTimer();
    req.on('data', onData);
    req.on('end', onEnd);
    return;
  }

  // 9. List transferred files in storage (Step 12: files.read scope)
  if (url.pathname === '/api/transfers' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(resolveHttpAuthorizedOwner(req), 'files.read')) {
      sendScopeDeniedHttp(res, 'files.read');
      return;
    }
    try {
      const safeTransfersRoot = ensureSafeTransfersDir(TRANSFERS_DIR);
      const files = [];
      for (const f of fs.readdirSync(safeTransfersRoot)) {
        if (f.endsWith('.part') || f.startsWith('.')) continue;
        try {
          const stat = fs.lstatSync(path.join(safeTransfersRoot, f));
          if (stat.isSymbolicLink() || !stat.isFile()) continue;
          files.push({
            filename: f,
            size: stat.size,
            mtime: stat.mtimeMs,
          });
        } catch {}
      }
      files.sort((a, b) => b.mtime - a.mtime);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ files }));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: e.message, ...(e.code === 'UNSAFE_TRANSFERS_DIR' ? { code: 'UNSAFE_TRANSFERS_DIR' } : {}) }));
    }
    return;
  }

  // 10. Open file or transfers folder on desktop host system (Step 11: owner-only)
  if (url.pathname === '/api/transfers/open' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can launch host files or folders.' }));
      return;
    }
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      try {
        const data = body ? JSON.parse(body) : {};
        const isDryRun = Boolean(
          data.dryRun ||
          data.test ||
          req.headers['x-dry-run'] === 'true' ||
          process.env.NODE_ENV === 'test'
        );

        if (data.action === 'folder' || !data.filename) {
          const safeTransfersRoot = ensureSafeTransfersDir(TRANSFERS_DIR);
          if (!isDryRun) {
            openFileOrFolder(safeTransfersRoot);
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: true, opened: safeTransfersRoot, dryRun: isDryRun }));
          return;
        }

        const safeTarget = resolveSafeExistingTransferPath(data.filename);
        if (!safeTarget) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'File not found on disk' }));
          return;
        }

        if (!isDryRun) {
          openFileOrFolder(safeTarget.finalPath);
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, opened: safeTarget.finalPath, dryRun: isDryRun }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }

  // 11. Download / Stream transferred file to client (Step 12: files.read / audio.read scope + Range/Content-Disposition hardening)
  if ((url.pathname.startsWith('/transfers/') || url.pathname === '/api/transfers/download') && (req.method === 'GET' || req.method === 'HEAD')) {
    const isMusicCache = url.pathname.startsWith('/transfers/music/');
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const dlOwner = resolveHttpAuthorizedOwner(req);
    const reqScope = isMusicCache ? 'audio.read' : 'files.read';
    if (!isRemoteScopeAllowed(dlOwner, reqScope)) {
      sendScopeDeniedHttp(res, reqScope);
      return;
    }
    let rawFilename = '';
    try {
      if (url.pathname === '/api/transfers/download') {
        rawFilename = url.searchParams.get('filename') || '';
      } else {
        rawFilename = decodeURIComponent(url.pathname.replace(/^\/transfers\//, ''));
      }
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Malformed filename encoding');
      return;
    }

    let finalPath = '';
    let cleanFilename = '';

    if (isMusicCache) {
      let decodedMusic = '';
      try {
        decodedMusic = decodeURIComponent(url.pathname.replace(/^\/transfers\/music\//, ''));
      } catch {
        res.writeHead(400, { 'Content-Type': 'text/plain' });
        res.end('Malformed music filename encoding');
        return;
      }
      const musicFilename = path.basename(decodedMusic);
      finalPath = resolveMusicFilePath(musicFilename);
      cleanFilename = musicFilename;
      if (!finalPath) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Music file not found in storage');
        return;
      }
      activeMusicStreams.add(res);
      broadcastAudioStatus();
      res.on('close', () => {
        activeMusicStreams.delete(res);
        broadcastAudioStatus();
      });
    } else {
      const safeTarget = resolveSafeExistingTransferPath(rawFilename);
      if (!safeTarget) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('File not found in storage');
        return;
      }
      finalPath = safeTarget.finalPath;
      cleanFilename = safeTarget.cleanFilename;
    }

    // Open once with O_RDONLY | O_NOFOLLOW to close the TOCTOU symlink/delete race
    let downloadFd;
    let stat;
    try {
      const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
      downloadFd = fs.openSync(finalPath, openFlags);
      stat = fs.fstatSync(downloadFd);
      if (!stat.isFile()) {
        fs.closeSync(downloadFd);
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('File not found in storage');
        return;
      }
    } catch {
      if (downloadFd !== undefined) {
        try { fs.closeSync(downloadFd); } catch {}
      }
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('File not found in storage');
      return;
    }

    const mime = getMimeType(cleanFilename);
    const disposition = url.searchParams.get('download') === '1' ? 'attachment' : 'inline';
    const range = req.headers.range;

    if (range) {
      const m = /^bytes=(\d*)-(\d*)$/.exec(String(range).trim());
      if (!m || (!m[1] && !m[2])) {
        try { fs.closeSync(downloadFd); } catch {}
        res.writeHead(416, { 'Content-Range': `bytes */${stat.size}`, 'Access-Control-Allow-Origin': '*' });
        res.end();
        return;
      }
      const start = m[1] ? parseInt(m[1], 10) : Math.max(0, stat.size - parseInt(m[2], 10));
      const end = m[1] && m[2] ? parseInt(m[2], 10) : stat.size - 1;

      if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || end < start || start >= stat.size || end >= stat.size) {
        try { fs.closeSync(downloadFd); } catch {}
        res.writeHead(416, {
          'Content-Range': `bytes */${stat.size}`,
          'Access-Control-Allow-Origin': '*',
        });
        res.end();
        return;
      }

      const chunkSize = end - start + 1;
      res.writeHead(206, {
        'Content-Range': `bytes ${start}-${end}/${stat.size}`,
        'Accept-Ranges': 'bytes',
        'Content-Length': chunkSize,
        'Content-Type': mime,
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-cache',
      });
      fs.createReadStream('', { fd: downloadFd, start, end, autoClose: true }).pipe(res);
      return;
    }

    const safeDispName = String(cleanFilename).replace(/["\r\n\\]/g, '_');
    res.writeHead(200, {
      'Content-Type': mime,
      'Content-Length': stat.size,
      'Content-Disposition': `${disposition}; filename="${safeDispName}"; filename*=UTF-8''${encodeURIComponent(cleanFilename)}`,
      'Accept-Ranges': 'bytes',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'no-cache',
    });

    fs.createReadStream('', { fd: downloadFd, autoClose: true }).pipe(res);
    return;
  }

  // 12. Audio Status Endpoint (Step 12: auth + audio.read scope)
  if (url.pathname === '/api/audio/status' && req.method === 'GET') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(resolveHttpAuthorizedOwner(req), 'audio.read')) {
      sendScopeDeniedHttp(res, 'audio.read');
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    });
    res.end(JSON.stringify(audioStatus()));
    return;
  }

  // 12b. Audio Player Control Endpoint (Step 12: audio.control scope + bounded body + rate limit)
  if (url.pathname === '/api/audio/control' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!isRemoteScopeAllowed(owner, 'audio.control')) {
      sendScopeDeniedHttp(res, 'audio.control');
      return;
    }
    if (!checkRemoteMutationRate(owner, req, res)) return;
    readJsonBody(req, res, 16 * 1024, async (data) => {
      try {
        const { action, playerId } = data || {};
        const success = await controlMediaPlayback(action, playerId);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success, action, isPlaying: currentPlayback().isPlaying }));
      } catch {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false }));
      }
    });
    return;
  }

  // 12c. Speaker Mute Toggle Endpoint (Step 12: audio.control scope + bounded body + rate limit)
  if (url.pathname === '/api/audio/mute-speaker' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!isRemoteScopeAllowed(owner, 'audio.control')) {
      sendScopeDeniedHttp(res, 'audio.control');
      return;
    }
    if (!checkRemoteMutationRate(owner, req, res)) return;
    readJsonBody(req, res, 16 * 1024, (data) => {
      let isMuted = false;
      if (typeof data.mute === 'boolean') {
        setSpeakerMute(data.mute);
        isMuted = data.mute;
      } else if (data.action === 'mute') {
        setSpeakerMute(true);
        isMuted = true;
      } else if (data.action === 'unmute') {
        setSpeakerMute(false);
        isMuted = false;
      } else {
        isMuted = toggleSpeakerMute();
      }
      broadcastAudioStatus();
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ success: true, isMuted }));
    });
    return;
  }

  // 12d. Audio Streaming Auto-Mute Settings (Step 12: audio.control scope + bounded body)
  if (url.pathname === '/api/audio/settings' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!isRemoteScopeAllowed(owner, 'audio.control')) {
      sendScopeDeniedHttp(res, 'audio.control');
      return;
    }
    if (!checkRemoteMutationRate(owner, req, res)) return;
    readJsonBody(req, res, 16 * 1024, (data) => {
      if (typeof data.autoMuteSpeakerOnStream === 'boolean') {
        autoMuteSpeakerOnStream = data.autoMuteSpeakerOnStream;
      }
      broadcastAudioStatus();
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ success: true, autoMuteSpeakerOnStream }));
    });
    return;
  }

  // 12e. Music Connector Now Playing Endpoint (Step 12: auth + audio.read/audio.control + bounded body)
  if (url.pathname === '/api/music/now-playing' && (req.method === 'GET' || req.method === 'POST')) {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (req.method === 'GET') {
      if (!isRemoteScopeAllowed(owner, 'audio.read')) {
        sendScopeDeniedHttp(res, 'audio.read');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify(latestMusicNowPlaying || { isPlaying: false }));
      return;
    }
    if (!isRemoteScopeAllowed(owner, 'audio.control')) {
      sendScopeDeniedHttp(res, 'audio.control');
      return;
    }
    if (!checkRemoteMutationRate(owner, req, res)) return;
    readJsonBody(req, res, 16 * 1024, (data) => {
      publishMusicMetadata(data);
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ success: true, payload: latestMusicNowPlaying }));
    });
    return;
  }

  // 12f. Git Activity Event Endpoint (Step 12: owner-only + bounded body)
  if (url.pathname === '/api/git/event' && req.method === 'POST') {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    const owner = resolveHttpAuthorizedOwner(req);
    if (!owner || !owner.isLoopback) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'OWNER_ONLY', error: 'Only the desktop owner can emit git activity events.' }));
      return;
    }
    readJsonBody(req, res, 16 * 1024, (data) => {
      const action = data.action === 'push' ? 'push' : 'commit';
      broadcastGitActivity(action);
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
      res.end(JSON.stringify({ success: true, action }));
    });
    return;
  }

  // 13. Audio Stream Endpoint (Step 12: auth + audio.read scope + concurrency cap)
  if (url.pathname === '/api/audio/stream' && (req.method === 'GET' || req.method === 'HEAD')) {
    if (!isRequestAuthorized(req)) {
      rejectUnauthorized(res, req);
      return;
    }
    if (!isRemoteScopeAllowed(resolveHttpAuthorizedOwner(req), 'audio.read')) {
      sendScopeDeniedHttp(res, 'audio.read');
      return;
    }
    if (req.method !== 'HEAD' && (activeAudioStreamsMp3.size + activeAudioStreamsOpus.size) >= MAX_AUDIO_STREAM_CLIENTS) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, code: 'STREAM_CAP_REACHED', error: 'Maximum concurrent audio stream listeners reached.' }));
      return;
    }
    const requestedCodec = (url.searchParams.get('codec') || '').toLowerCase().trim();
    const useOpus = requestedCodec === 'opus';
    const contentType = useOpus ? 'audio/webm; codecs=opus' : 'audio/mpeg';

    if (req.method === 'HEAD') {
      res.writeHead(200, {
        'Content-Type': contentType,
        'Connection': 'keep-alive',
        'Access-Control-Allow-Origin': '*',
      });
      res.end();
      return;
    }

    res.writeHead(200, {
      'Content-Type': contentType,
      'Transfer-Encoding': 'chunked',
      'Cache-Control': 'no-cache, no-store, must-revalidate',
      'Pragma': 'no-cache',
      'Expires': '0',
      'Connection': 'keep-alive',
      'Access-Control-Allow-Origin': '*',
    });

    const isFirstClientTotal = activeAudioStreamsMp3.size === 0 && activeAudioStreamsOpus.size === 0;
    if (useOpus) {
      activeAudioStreamsOpus.add(res);
      startAudioBroadcasterOpus();
    } else {
      activeAudioStreamsMp3.add(res);
      startAudioBroadcasterMp3();
    }

    // Auto-mute PC speaker while streaming to phone
    if (isFirstClientTotal && autoMuteSpeakerOnStream) {
      previousSpeakerMuteState = getSpeakerMuteState();
      console.log(`[Bridge Audio] Mobile stream connected (${useOpus ? 'Opus' : 'MP3'}): auto-muting PC speaker (previous mute: ${previousSpeakerMuteState})`);
      setSpeakerMute(true);
    }
    broadcastAudioStatus();

    const cleanup = () => {
      if (useOpus) {
        activeAudioStreamsOpus.delete(res);
      } else {
        activeAudioStreamsMp3.delete(res);
      }
      stopAudioBroadcasterIfNoClients();

      // Restore PC speaker state when all mobile listeners disconnect
      if (activeAudioStreamsMp3.size === 0 && activeAudioStreamsOpus.size === 0 && autoMuteSpeakerOnStream) {
        console.log(`[Bridge Audio] Mobile listeners disconnected: restoring PC speaker mute state to ${previousSpeakerMuteState ?? false}`);
        setSpeakerMute(previousSpeakerMuteState !== null ? previousSpeakerMuteState : false);
        previousSpeakerMuteState = null;
      }
      broadcastAudioStatus();
    };

    req.on('close', cleanup);
    req.on('end', cleanup);
    res.on('error', cleanup);
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not Found');
};

const httpServer = http.createServer(serverHandler);
const httpsServer = https.createServer({
  key: tlsEngine.getKey(),
  cert: tlsEngine.getCert(),
}, serverHandler);

// Step 09: Enforce headersTimeout and gate Expect: 100-continue through auth/length/quota checks
httpServer.headersTimeout = 30_000;
httpsServer.headersTimeout = 30_000;
httpServer.on('checkContinue', (req, res) => serverHandler(req, res, { isExpectContinue: true }));
httpsServer.on('checkContinue', (req, res) => serverHandler(req, res, { isExpectContinue: true }));

// Preserve server reference for backward compatibility
const server = httpServer;

createWebSocketServer(httpServer, 'http');
createWebSocketServer(httpsServer, 'https');

const masterServer = net.createServer((socket) => {
  tlsEngine.multiplexSocket(socket, httpServer, httpsServer);
});

function startServer(portToTry) {
  // Step 10: remove orphaned .soko-tmp-*.part regular files from prior crashes
  const cleanedTemps = cleanupOrphanedUploadTemps(TRANSFERS_DIR);
  if (cleanedTemps > 0) {
    console.log(`[Bridge Transfer Cleanup] Removed ${cleanedTemps} orphaned upload temp file(s) on startup.`);
  }

  corsHardener.setPort(portToTry);
  masterServer.once('error', (err) => {
    console.error('[Bridge] Server error:', err);
    process.exit(1);
  });

  masterServer.listen(portToTry, '127.0.0.1', () => {
    const addr = masterServer.address();
    PORT = addr && typeof addr === 'object' ? addr.port : portToTry;
    corsHardener.setPort(PORT);
    console.log('================================================================');
    console.log(` Soko Universal Connection Bridge running on port ${PORT} (loopback only)`);
    console.log(` TLS Certificate SHA-256 Fingerprint: ${tlsEngine.getFingerprint()}`);
    console.log('----------------------------------------------------------------');
    console.log(' Local desktop URLs:');
    console.log(`   ► https://127.0.0.1:${PORT} (Local PC testing)`);
    console.log(`   ► http://127.0.0.1:${PORT}`);
    console.log('----------------------------------------------------------------');
    console.log(` WebSocket Conduit: wss://127.0.0.1:${PORT} & ws://127.0.0.1:${PORT}`);
    console.log(' REST Endpoints:    POST /api/notify | POST /api/cli | POST /api/transfer');
    console.log(' File Endpoints:    POST /api/transfer/cancel | POST /api/transfer/retry | POST /api/upload');
    console.log(' Auth Endpoints:    POST /api/auth/refresh | POST /api/auth/revoke-all');
    console.log(' Discovery:         loopback only; LAN advertisement disabled');
    console.log(' Zero-Trust:        30-day token TTL, Rate Limiting & OS Trust Store active');
    console.log('================================================================');

    // Resolve the active player before considering lower-priority audio streams.
    if (linuxPlayer) linuxPlayer.start().then(pollAudio);
    else void pollAudio();
    setInterval(pollAudio, 2500);

    // Auto-discover and safely supervise soko-music-connector sidecar if available
    ensureMusicConnectorDaemon();
  });
}

if (require.main === module) {
  const handleShutdownSignal = () => {
    shutdownActiveTransfers('Bridge shutting down');
    try { masterServer.close(); } catch {}
    process.exit(0);
  };
  process.once('SIGTERM', handleShutdownSignal);
  process.once('SIGINT', handleShutdownSignal);
  process.on('exit', () => {
    for (const upload of activeUploads.values()) {
      try {
        if (upload.partPath && fs.existsSync(upload.partPath)) fs.unlinkSync(upload.partPath);
      } catch {}
    }
  });
  startServer(PORT);
}

module.exports = {
  startServer,
  resolveFfmpegPath,
  getPlatformAudioInputArgs,
  getDefaultMonitorSource,
  hotSwapAudioDevice,
  broadcastAudioStatus,
  bridgeLogger,
  activeAudioStreamsMp3,
  activeAudioStreamsOpus,
  scanAvailableDevices,
  sanitizeDeviceName,
  getDiscoveredUnpairedDevices,
  activeClients,
  broadcastDiscoveredDevices,
  sendWsPacket,
  broadcastPacket,
};
