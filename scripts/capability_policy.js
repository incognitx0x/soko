/**
 * Step 11 — Remote Feature Scopes, Persistent Toggles & Destructive Confirmations (S-04)
 *
 * Implements TRANSPORT_THREAT_MODEL.md least-privilege controls:
 * - Default pairing grants only ['device.read', 'telemetry.read'] (never cli/agent/files/device.manage)
 * - Remote CLI and remote agent prompt dispatch default OFF and persist in 0600 JSON
 * - Approved workspace allowlist (realpathSync containment, fail-closed when empty)
 * - One-use, expiring, principal+action+target-bound destructive confirmations
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

// Step 11 (S-04): Capabilities enforced on HTTP/WS handlers & broadcasts today.
const ENFORCED_REMOTE_CAPABILITIES = Object.freeze([
  'device.read',
  'telemetry.read',
  'agent.read',
  'agent.prompt',
  'cli.read',
]);
// Reserved capabilities scheduled for enforcement in Step 12 — rejected until active
// so operators never get a false least-privilege guarantee.
const RESERVED_REMOTE_CAPABILITIES = Object.freeze([
  'files.write',
  'files.read',
  'files.manage',
  'audio.read',
  'audio.control',
  'notify.write',
  'auth.refresh',
]);
const REMOTE_CAPABILITIES = Object.freeze([
  ...ENFORCED_REMOTE_CAPABILITIES,
  ...RESERVED_REMOTE_CAPABILITIES,
]);
const ENFORCED_CAPABILITY_SET = new Set(ENFORCED_REMOTE_CAPABILITIES);
const RESERVED_CAPABILITY_SET = new Set(RESERVED_REMOTE_CAPABILITIES);
const DEFAULT_DEVICE_SCOPES = Object.freeze(['device.read', 'telemetry.read']);

// Defense-in-depth heuristic layered on top of removing --dangerously-skip-permissions.
// Natural-language phrasing can bypass regex inspection, so callers must still rely on
// the remoteAgentDispatchEnabled toggle, agent.prompt scope, and approvedWorkspaces.
const DESTRUCTIVE_PROMPT_PATTERNS = [
  /\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\b|-[a-zA-Z]*f[a-zA-Z]*\s+-[a-zA-Z]*[rR][a-zA-Z]*\b|--recursive\b|--force\b)/i,
  /\bgit\s+push\b[\s\S]*?(?:--force\b|--force-with-lease\b|(?:^|\s)-f\b|\s\+[a-zA-Z0-9._\/-]+)/i,
  /\bgit\s+reset\s+--hard\b/i,
  /\bgit\s+clean\b[\s\S]*?(?:-[a-zA-Z]*f\b|--force\b)/i,
  /\bgit\s+branch\s+-D\b/,
  /\bgit\s+restore\s+(?:\.|\*|--worktree)/i,
  /\bdrop\s+(table|database|schema)\b/i,
  /\btruncate\s+table\b/i,
  /\bdelete\s+from\s+[a-zA-Z0-9_."`]+/i,
  /\bfind\b[\s\S]*?\s-delete\b/i,
  /\bshred\b/i,
  /\bmkfs(\.[a-z0-9]+)?\b/i,
  /\bdd\s+if=/i,
  /\bchmod\s+(?:-[a-zA-Z]*R\s+)?0?777\b/i,
  /\bsudo\b/i,
  /--no-verify\b/i,
  /--dangerously-skip-permissions\b/i,
];

function validateRequestedScopes(scopes) {
  if (!Array.isArray(scopes)) {
    return { ok: false, error: 'scopes must be an array of capability strings.' };
  }
  const clean = [];
  const seen = new Set();
  for (const s of scopes) {
    if (typeof s !== 'string') {
      return { ok: false, error: 'All scope entries must be strings.' };
    }
    const trimmed = s.trim();
    if (trimmed === 'device.manage' || trimmed === '*') {
      return { ok: false, error: `Scope '${trimmed}' is desktop-owner-only and cannot be assigned remotely.` };
    }
    if (RESERVED_CAPABILITY_SET.has(trimmed)) {
      return { ok: false, error: `Scope '${trimmed}' is reserved and not yet enforced.` };
    }
    if (!ENFORCED_CAPABILITY_SET.has(trimmed)) {
      return { ok: false, error: `Unknown capability scope: '${trimmed}'.` };
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      clean.push(trimmed);
    }
  }
  return { ok: true, scopes: clean };
}

function defaultRemoteFeatures() {
  return {
    version: 1,
    remoteCliEnabled: false,
    remoteAgentDispatchEnabled: false,
    approvedWorkspaces: [],
    updatedAt: 0,
  };
}

function getRemoteFeaturesPath(configDir) {
  return path.join(configDir, 'remote_features.json');
}

function loadRemoteFeatures(configDir) {
  const filePath = getRemoteFeaturesPath(configDir);
  if (!fs.existsSync(filePath)) return defaultRemoteFeatures();
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return defaultRemoteFeatures();
    }
    const workspaces = [];
    if (Array.isArray(raw.approvedWorkspaces)) {
      for (const ws of raw.approvedWorkspaces.slice(0, 32)) {
        if (typeof ws === 'string' && ws.trim()) {
          try {
            const real = fs.realpathSync(ws.trim());
            if (fs.statSync(real).isDirectory() && !workspaces.includes(real)) {
              workspaces.push(real);
            }
          } catch {}
        }
      }
    }
    return {
      version: 1,
      remoteCliEnabled: raw.remoteCliEnabled === true,
      remoteAgentDispatchEnabled: raw.remoteAgentDispatchEnabled === true,
      approvedWorkspaces: workspaces,
      updatedAt: typeof raw.updatedAt === 'number' && Number.isFinite(raw.updatedAt) ? raw.updatedAt : 0,
    };
  } catch {
    // Fail closed on corrupt/unreadable configuration
    return defaultRemoteFeatures();
  }
}

function saveRemoteFeatures(configDir, features) {
  fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  const filePath = getRemoteFeaturesPath(configDir);
  const tmpPath = `${filePath}.tmp.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  const payload = {
    version: 1,
    remoteCliEnabled: features.remoteCliEnabled === true,
    remoteAgentDispatchEnabled: features.remoteAgentDispatchEnabled === true,
    approvedWorkspaces: Array.isArray(features.approvedWorkspaces) ? features.approvedWorkspaces.slice(0, 32) : [],
    updatedAt: Date.now(),
  };
  fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600 });
  if (os.platform() !== 'win32') {
    try { fs.chmodSync(tmpPath, 0o600); } catch {}
  }
  fs.renameSync(tmpPath, filePath);
  if (os.platform() !== 'win32') {
    try { fs.chmodSync(filePath, 0o600); } catch {}
  }
  return payload;
}

function isDestructivePrompt(prompt) {
  if (typeof prompt !== 'string') return false;
  return DESTRUCTIVE_PROMPT_PATTERNS.some((re) => re.test(prompt));
}

function isPathWithinApprovedWorkspaces(targetPath, approvedWorkspaces) {
  if (!targetPath || typeof targetPath !== 'string') return false;
  if (!Array.isArray(approvedWorkspaces) || approvedWorkspaces.length === 0) return false;
  let realTarget;
  try {
    realTarget = fs.realpathSync(targetPath);
  } catch {
    return false;
  }
  const foldCase = os.platform() === 'win32' || os.platform() === 'darwin';
  const normTarget = foldCase ? realTarget.toLowerCase() : realTarget;

  for (const ws of approvedWorkspaces) {
    if (typeof ws !== 'string' || !ws.trim()) continue;
    let realWs;
    try {
      realWs = fs.realpathSync(ws.trim());
    } catch {
      continue;
    }
    const normWs = foldCase ? realWs.toLowerCase() : realWs;
    const rel = path.relative(normWs, normTarget);
    if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
      return true;
    }
  }
  return false;
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function safeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * One-use, expiring, principal+action+target-bound destructive confirmation manager.
 */
function createConfirmationManager(options = {}) {
  const defaultTtlMs = options.ttlMs || 60_000;
  const maxPending = options.maxPending || 64;
  const nowFn = options.nowFn || (() => Date.now());
  // Map<confirmationId, { action, principalKey, targetDigest, expiresAt }>
  const pending = new Map();

  function pruneExpired(nowMs) {
    for (const [id, rec] of pending.entries()) {
      if (rec.expiresAt <= nowMs) pending.delete(id);
    }
  }

  function issue({ action, principalKey, target, ttlMs = defaultTtlMs }) {
    if (typeof action !== 'string' || !action.trim()) {
      throw new Error('Confirmation action is required.');
    }
    if (typeof principalKey !== 'string' || !principalKey.trim()) {
      throw new Error('Confirmation principalKey is required.');
    }
    const nowMs = nowFn();
    pruneExpired(nowMs);
    if (pending.size >= maxPending) {
      const oldest = pending.keys().next().value;
      if (oldest !== undefined) pending.delete(oldest);
    }
    const boundedTtl = Math.min(Math.max(1000, Number(ttlMs) || defaultTtlMs), 300_000);
    const confirmationId = crypto.randomBytes(24).toString('hex');
    const targetDigest = sha256Hex(target === undefined ? '*' : target);
    const expiresAt = nowMs + boundedTtl;
    pending.set(confirmationId, {
      action: action.trim(),
      principalKey: principalKey.trim(),
      targetDigest,
      expiresAt,
    });
    return { confirmationId, action: action.trim(), targetDigest, expiresAt };
  }

  function consume({ confirmationId, action, principalKey, target }) {
    if (typeof confirmationId !== 'string' || !/^[0-9a-f]{48}$/.test(confirmationId)) {
      return { ok: false, code: confirmationId ? 'CONFIRMATION_INVALID' : 'CONFIRMATION_REQUIRED' };
    }
    const nowMs = nowFn();
    pruneExpired(nowMs);

    // Find record via constant-time ID match
    let matchedId = null;
    let rec = null;
    for (const [id, entry] of pending.entries()) {
      if (safeEqualStrings(id, confirmationId)) {
        matchedId = id;
        rec = entry;
      }
    }
    if (!rec) {
      return { ok: false, code: 'CONFIRMATION_INVALID' };
    }
    if (rec.expiresAt <= nowMs) {
      pending.delete(matchedId);
      return { ok: false, code: 'CONFIRMATION_EXPIRED' };
    }
    if (!safeEqualStrings(rec.action, String(action || '').trim())) {
      return { ok: false, code: 'CONFIRMATION_ACTION_MISMATCH' };
    }
    if (!safeEqualStrings(rec.principalKey, String(principalKey || '').trim())) {
      return { ok: false, code: 'CONFIRMATION_DEVICE_MISMATCH' };
    }
    const expectedDigest = sha256Hex(target === undefined ? '*' : target);
    if (!safeEqualStrings(rec.targetDigest, expectedDigest)) {
      return { ok: false, code: 'CONFIRMATION_TARGET_MISMATCH' };
    }

    // Atomic single-use deletion BEFORE returning ok
    pending.delete(matchedId);
    return { ok: true };
  }

  return {
    issue,
    consume,
    size: () => pending.size,
  };
}

module.exports = {
  REMOTE_CAPABILITIES,
  ENFORCED_REMOTE_CAPABILITIES,
  RESERVED_REMOTE_CAPABILITIES,
  DEFAULT_DEVICE_SCOPES,
  validateRequestedScopes,
  defaultRemoteFeatures,
  loadRemoteFeatures,
  saveRemoteFeatures,
  isDestructivePrompt,
  isPathWithinApprovedWorkspaces,
  sha256Hex,
  createConfirmationManager,
};
