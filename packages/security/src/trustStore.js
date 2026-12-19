/**
 * Secure Trust Store & Device Credential Repository.
 * 
 * Manages authorized companion devices and persistent cryptographic tokens.
 * Features:
 * - Standard OS configuration path storage (XDG / AppData / Application Support)
 * - Strict POSIX file permissions (0600: read/write by owner only)
 * - Safe atomic writes using temporary swap files
 * - Seamless automatic migration from legacy transfers/.trust_store.json
 * - Token enrichment with 30-day TTL and refresh tokens
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const {
  ensureConfigDir,
  ensurePrivateDir,
  assertPrivateRegularFile,
  atomicWritePrivateFile,
  safeEqualStrings,
  getSecurityPaths,
  DEFAULT_TOKEN_TTL_MS,
} = require('./config');

// Single canonical source of truth for remote capability scopes (Step 12: all 12 enforced)
const ENFORCED_REMOTE_CAPABILITIES = Object.freeze([
  'device.read',
  'telemetry.read',
  'agent.read',
  'agent.prompt',
  'cli.read',
  'files.write',
  'files.read',
  'files.manage',
  'audio.read',
  'audio.control',
  'notify.write',
  'auth.refresh',
]);
const RESERVED_REMOTE_CAPABILITIES = Object.freeze([]);
const REMOTE_CAPABILITIES = ENFORCED_REMOTE_CAPABILITIES;
const DEFAULT_DEVICE_SCOPES = Object.freeze(['device.read', 'telemetry.read', 'auth.refresh']);
const ALLOWED_REMOTE_SCOPES = new Set(REMOTE_CAPABILITIES);
const UNSAFE_DEVICE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function normalizeScopes(rawScopes) {
  if (!Array.isArray(rawScopes)) return [...DEFAULT_DEVICE_SCOPES];
  const out = [];
  for (const s of rawScopes) {
    if (typeof s === 'string' && ALLOWED_REMOTE_SCOPES.has(s) && !out.includes(s)) {
      out.push(s);
    }
  }
  return out;
}

class TrustStore {
  /**
   * @param {Object} options
   * @param {string} [options.configDir] - Custom config directory
   * @param {string} [options.legacyTransfersDir] - Path to legacy transfers directory
   */
  constructor(options = {}) {
    this.configDir = ensureConfigDir(options.configDir);
    this.paths = getSecurityPaths(this.configDir);
    this.legacyTransfersDir = options.legacyTransfersDir || path.resolve(process.cwd(), 'transfers');
    this.store = new Map();
    this.load();
  }

  /**
   * Loads trust store from disk, migrating legacy records if necessary.
   */
  load() {
    this.store.clear();
    const filePath = this.paths.trustStorePath;

    // Check if new store exists (fail closed on corrupt/symlinked store — never fall back to legacy credentials)
    if (fs.existsSync(filePath)) {
      try {
        assertPrivateRegularFile(filePath, true);
        const raw = fs.readFileSync(filePath, 'utf8');
        const data = JSON.parse(raw);
        if (data && typeof data === 'object' && !Array.isArray(data)) {
          for (const [id, record] of Object.entries(data)) {
            if (UNSAFE_DEVICE_KEYS.has(id) || !record || typeof record !== 'object') continue;
            this.store.set(id, this._normalizeRecord(id, record));
          }
        }
        return this.store;
      } catch (err) {
        console.error('[TrustStore] Error loading trust store (failing closed, skipping legacy fallback):', err.message);
        return this.store;
      }
    }

    // Check for legacy trust store in transfers/ (only when no new store exists)
    const legacyPath = path.join(this.legacyTransfersDir, '.trust_store.json');
    if (fs.existsSync(legacyPath)) {
      try {
        assertPrivateRegularFile(legacyPath, true);
        console.log(`[TrustStore] Migrating legacy trust store from ${legacyPath} to ${filePath}...`);
        const raw = fs.readFileSync(legacyPath, 'utf8');
        const data = JSON.parse(raw);
        if (data && typeof data === 'object' && !Array.isArray(data)) {
          for (const [id, record] of Object.entries(data)) {
            if (UNSAFE_DEVICE_KEYS.has(id) || !record || typeof record !== 'object') continue;
            this.store.set(id, this._normalizeRecord(id, record));
          }
        }
        this.save();
        console.log(`[TrustStore] Successfully migrated ${this.store.size} device(s) to secure trust store.`);
        return this.store;
      } catch (err) {
        console.warn('[TrustStore] Failed to migrate legacy trust store:', err.message);
      }
    }

    return this.store;
  }

  /**
   * Enriches/normalizes device records with expiration and refresh token fields.
   */
  _normalizeRecord(deviceId, record) {
    const now = Date.now();
    const pairedAt = record.pairedAt || record.createdAt || now;
    const createdAt = record.createdAt || pairedAt;
    const expiresAt = record.expiresAt || (createdAt + DEFAULT_TOKEN_TTL_MS);
    const token = record.token || crypto.randomBytes(16).toString('hex');
    const refreshToken = record.refreshToken || crypto.randomBytes(16).toString('hex');
    const sessionKey = record.sessionKey || crypto.randomBytes(32).toString('hex');

    return {
      id: deviceId,
      name: record.name || 'Mobile Companion',
      model: record.model || 'Companion Device',
      token,
      refreshToken,
      sessionKey,
      replayEpoch: Number.isSafeInteger(record.replayEpoch) && record.replayEpoch > 0 ? record.replayEpoch : 1,
      scopes: normalizeScopes(record.scopes),
      createdAt,
      pairedAt,
      expiresAt,
      lastSeen: record.lastSeen || now,
    };
  }

  /**
   * Atomically saves trust store to disk with 0600 permissions.
   */
  save() {
    try {
      ensurePrivateDir(this.configDir);
      const filePath = this.paths.trustStorePath;
      const obj = Object.create(null);
      for (const [k, v] of this.store.entries()) {
        if (!UNSAFE_DEVICE_KEYS.has(k)) obj[k] = v;
      }
      const json = JSON.stringify(obj, null, 2);
      atomicWritePrivateFile(filePath, json);
      return true;
    } catch (e) {
      console.warn('[TrustStore] Failed to atomically save trust store:', e.message);
      return false;
    }
  }

  /**
   * Sets strict file permissions (0600: read/write by owner only) after verifying non-symlink regular file.
   */
  _ensureFilePermissions(filePath) {
    if (fs.existsSync(filePath)) {
      assertPrivateRegularFile(filePath, true);
    }
  }

  get(deviceId) {
    return this.store.get(deviceId);
  }

  set(deviceId, record) {
    const normalized = this._normalizeRecord(deviceId, record);
    this.store.set(deviceId, normalized);
    this.save();
    return normalized;
  }

  delete(deviceId) {
    const deleted = this.store.delete(deviceId);
    if (deleted) {
      this.save();
    }
    return deleted;
  }

  has(deviceId) {
    return this.store.has(deviceId);
  }

  clear() {
    this.store.clear();
    this.save();
  }

  entries() {
    return this.store.entries();
  }

  values() {
    return this.store.values();
  }

  keys() {
    return this.store.keys();
  }

  get size() {
    return this.store.size;
  }

  /**
   * Finds a device record by Bearer token using full-scan constant-time comparison.
   */
  findByToken(token) {
    if (typeof token !== 'string' || !token) return null;
    let matched = null;
    for (const [, dev] of this.store.entries()) {
      if (dev && typeof dev.token === 'string' && safeEqualStrings(dev.token, token)) {
        matched = dev;
      }
    }
    return matched;
  }

  /**
   * Finds a device record by refresh token using full-scan constant-time comparison.
   */
  findByRefreshToken(refreshToken) {
    if (typeof refreshToken !== 'string' || !refreshToken) return null;
    let matched = null;
    for (const [, dev] of this.store.entries()) {
      if (dev && typeof dev.refreshToken === 'string' && safeEqualStrings(dev.refreshToken, refreshToken)) {
        matched = dev;
      }
    }
    return matched;
  }

  getScopes(deviceId) {
    const rec = this.store.get(deviceId);
    if (!rec) return [];
    return [...normalizeScopes(rec.scopes)];
  }

  hasScope(deviceId, scope) {
    if (!deviceId || typeof scope !== 'string') return false;
    const rec = this.store.get(deviceId);
    if (!rec) return false;
    return normalizeScopes(rec.scopes).includes(scope);
  }

  /**
   * Updates scopes for deviceId AND any alias records sharing the same sessionKey.
   */
  setScopes(deviceId, scopes) {
    const target = this.store.get(deviceId);
    if (!target) return null;
    const normalized = normalizeScopes(scopes);
    target.scopes = normalized;
    if (target.sessionKey) {
      for (const rec of this.store.values()) {
        if (rec && typeof rec.sessionKey === 'string' && safeEqualStrings(rec.sessionKey, target.sessionKey)) {
          rec.scopes = [...normalized];
        }
      }
    }
    this.save();
    return [...normalized];
  }

  getAll() {
    return Object.fromEntries(this.store);
  }
}

module.exports = {
  TrustStore,
  REMOTE_CAPABILITIES,
  ENFORCED_REMOTE_CAPABILITIES,
  RESERVED_REMOTE_CAPABILITIES,
  DEFAULT_DEVICE_SCOPES,
};
