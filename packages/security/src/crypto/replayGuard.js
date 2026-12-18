/**
 * Replay Attack Defense & Monotonic Window Guard.
 * 
 * Protects communication conduits against packet capture and re-transmission attacks.
 * Features:
 * - Clock drift validation against system epoch time (rejects drifted timestamps)
 * - Monotonic sequence checking with sliding bitmap window for out-of-order networks
 * - Independent tracking per peer device ID
 */

const { CRYPTO_CONSTANTS } = require('./constants');

class ReplayGuard {
  /**
   * @param {Object} [options]
   * @param {number} [options.maxDriftMs] - Maximum allowed timestamp drift
   * @param {number} [options.windowCapacity] - Sliding window capacity
   * @param {number|null} [options.maxEntries=512] - Maximum tracked peer/socket entries (oldest evicted)
   * @param {number|null} [options.entryTtlMs=null] - Optional idle TTL in ms for evicting stale entries
   */
  constructor(options = {}) {
    this.maxDriftMs = options.maxDriftMs || CRYPTO_CONSTANTS.MAX_TIMESTAMP_DRIFT_MS;
    this.windowCapacity = options.windowCapacity || CRYPTO_CONSTANTS.REPLAY_WINDOW_CAPACITY;
    this.maxEntries = options.maxEntries === undefined ? 512 : options.maxEntries;
    this.entryTtlMs = options.entryTtlMs === undefined ? null : options.entryTtlMs;
    // Map of deviceId -> { highestPacketId: number, seenIds: Set<number>, lastSeenMs: number }
    this.deviceStates = new Map();
  }

  /**
   * Evicts expired entries (if entryTtlMs is configured).
   * @param {number} [nowMs]
   */
  evictExpired(nowMs = Date.now()) {
    if (!this.entryTtlMs || this.entryTtlMs <= 0) return;
    for (const [key, state] of this.deviceStates.entries()) {
      if (nowMs - state.lastSeenMs > this.entryTtlMs) {
        this.deviceStates.delete(key);
      }
    }
  }

  /**
   * Read-only validation of an incoming packet timestamp and sequence ID.
   * Never mutates replay state (call record() only after authentication/GCM succeeds).
   *
   * @param {string} deviceId - Peer/device/epoch identifier
   * @param {number} packetId - Monotonically increasing safe integer sequence number
   * @param {number} timestamp - Unix epoch milliseconds when the packet was created
   * @param {number} [nowMs] - Current time override for deterministic testing
   * @returns {{ valid: boolean, reason?: string, driftMs?: number, packetId?: number, highestPacketId?: number }}
   */
  check(deviceId, packetId, timestamp, nowMs = Date.now()) {
    if (!Number.isSafeInteger(packetId) || packetId < 0) {
      return { valid: false, reason: 'INVALID_PACKET_ID' };
    }

    if (typeof timestamp !== 'number' || timestamp <= 0 || !Number.isFinite(timestamp)) {
      return { valid: false, reason: 'INVALID_TIMESTAMP' };
    }

    // 1. Clock drift check (also rejects host/client clock rollback > maxDriftMs)
    const drift = Math.abs(nowMs - timestamp);
    if (drift > this.maxDriftMs) {
      return {
        valid: false,
        reason: 'TIMESTAMP_EXPIRED',
        driftMs: drift,
      };
    }

    // 2. Sequence replay check (read-only)
    const state = this.deviceStates.get(deviceId);
    if (!state) {
      return { valid: true };
    }

    if (this.entryTtlMs && this.entryTtlMs > 0 && nowMs - state.lastSeenMs > this.entryTtlMs) {
      return { valid: true };
    }

    // Duplicate check
    if (state.seenIds.has(packetId)) {
      return {
        valid: false,
        reason: 'DUPLICATE_PACKET_ID',
        packetId,
      };
    }

    // Out-of-order check (packetId < highestPacketId)
    if (packetId < state.highestPacketId) {
      const distance = state.highestPacketId - packetId;
      if (distance >= this.windowCapacity) {
        return {
          valid: false,
          reason: 'PACKET_BEHIND_WINDOW',
          packetId,
          highestPacketId: state.highestPacketId,
        };
      }
    }

    return { valid: true };
  }

  /**
   * Records a validated (and authenticated) packetId into the peer's sliding window.
   *
   * @param {string} deviceId
   * @param {number} packetId
   * @param {number} [nowMs]
   */
  record(deviceId, packetId, nowMs = Date.now()) {
    if (!Number.isSafeInteger(packetId) || packetId < 0) return;

    let state = this.deviceStates.get(deviceId);
    if (state && this.entryTtlMs && this.entryTtlMs > 0 && nowMs - state.lastSeenMs > this.entryTtlMs) {
      this.deviceStates.delete(deviceId);
      state = undefined;
    }

    if (!state) {
      this.evictExpired(nowMs);
      if (this.maxEntries && this.maxEntries > 0 && this.deviceStates.size >= this.maxEntries) {
        // Evict least-recently-seen entry (Map preserves insertion/touch order)
        const oldestKey = this.deviceStates.keys().next().value;
        if (oldestKey !== undefined) this.deviceStates.delete(oldestKey);
      }
      state = {
        highestPacketId: packetId,
        seenIds: new Set([packetId]),
        lastSeenMs: nowMs,
      };
      this.deviceStates.set(deviceId, state);
      return;
    }

    // Refresh LRU position
    this.deviceStates.delete(deviceId);
    this.deviceStates.set(deviceId, state);
    state.lastSeenMs = nowMs;

    if (packetId > state.highestPacketId) {
      state.highestPacketId = packetId;
      state.seenIds.add(packetId);

      // Prune entries strictly outside the sliding window (highest - id >= windowCapacity)
      if (state.seenIds.size > this.windowCapacity) {
        const minKept = state.highestPacketId - this.windowCapacity;
        for (const id of state.seenIds) {
          if (id <= minKept) {
            state.seenIds.delete(id);
          }
        }
      }
      return;
    }

    state.seenIds.add(packetId);
  }

  /**
   * Validates an incoming packet timestamp and monotonic sequence ID, and records it if valid.
   *
   * @param {string} deviceId - Remote peer device identifier
   * @param {number} packetId - Monotonically increasing sequence number
   * @param {number} timestamp - Unix epoch milliseconds when the packet was created
   * @param {number} [nowMs] - Current time override for deterministic testing
   * @returns {{ valid: boolean, reason?: string }}
   */
  checkAndRecord(deviceId, packetId, timestamp, nowMs = Date.now()) {
    const result = this.check(deviceId, packetId, timestamp, nowMs);
    if (!result.valid) return result;
    this.record(deviceId, packetId, nowMs);
    return result;
  }

  /**
   * Resets replay state for a specific device (e.g. on clean re-pair).
   * @param {string} deviceId
   */
  resetDevice(deviceId) {
    this.deviceStates.delete(deviceId);
  }

  /**
   * Clears all device tracking state.
   */
  clear() {
    this.deviceStates.clear();
  }
}

module.exports = { ReplayGuard };
