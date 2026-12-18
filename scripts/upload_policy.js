/**
 * Step 09 — Upload Resource Bounds & Admission Policy (S-03)
 *
 * Enforces TRANSPORT_THREAT_MODEL.md ceilings for /api/upload:
 * - Strict single numeric Content-Length (rejects absent, chunked, CL+TE smuggling, duplicates)
 * - Per-transfer streaming byte ceiling (hard cap: 512 MiB)
 * - Per-device daily UTC quota reservations (hard cap: 2 GiB/day)
 * - Bounded concurrent admission (hard cap: 1 per device, 4 globally)
 * - Idle timeout between chunks (hard cap: 30s)
 * - Strict 64-hex SHA-256 validation and timing-safe comparison
 *
 * Optional env overrides are strictly clamped downward (never unbounded).
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const DAY_MS = 86_400_000;
const UPLOAD_TEMP_RE = /^\.soko-tmp-[a-zA-Z0-9_-]+\.part$/;
const MAX_COLLISION_ATTEMPTS = 1000;
const MAX_FILENAME_BYTES = 240; // Leave headroom under 255-byte NAME_MAX on POSIX/NTFS
const LINK_FALLBACK_CODES = new Set(['EXDEV', 'EPERM', 'ENOSYS', 'ENOTSUP', 'EINVAL']);
const DOS_RESERVED_RE = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;

const HARD_LIMITS = Object.freeze({
  MAX_UPLOAD_BYTES: 512 * 1024 * 1024, // 512 MiB
  MAX_DAILY_UPLOAD_BYTES_PER_DEVICE: 2 * 1024 * 1024 * 1024, // 2 GiB
  MAX_ACTIVE_UPLOADS_PER_DEVICE: 1,
  MAX_ACTIVE_UPLOADS_GLOBAL: 4,
  UPLOAD_IDLE_TIMEOUT_MS: 30_000, // 30s
  MAX_QUOTA_ENTRIES: 1024,
});

function readClampedPositiveInt(rawValue, hardMax) {
  if (typeof rawValue !== 'string' || !/^\d+$/.test(rawValue.trim())) {
    return hardMax;
  }
  const parsed = Number(rawValue.trim());
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return hardMax;
  }
  return Math.min(parsed, hardMax);
}

function resolveUploadPolicy(env = process.env) {
  return {
    maxUploadBytes: readClampedPositiveInt(env.SOKO_UPLOAD_MAX_BYTES, HARD_LIMITS.MAX_UPLOAD_BYTES),
    maxDailyBytesPerDevice: readClampedPositiveInt(
      env.SOKO_UPLOAD_DAILY_QUOTA_BYTES,
      HARD_LIMITS.MAX_DAILY_UPLOAD_BYTES_PER_DEVICE
    ),
    maxActivePerDevice: readClampedPositiveInt(
      env.SOKO_UPLOAD_MAX_ACTIVE_PER_DEVICE,
      HARD_LIMITS.MAX_ACTIVE_UPLOADS_PER_DEVICE
    ),
    maxActiveGlobal: readClampedPositiveInt(
      env.SOKO_UPLOAD_MAX_ACTIVE_GLOBAL,
      HARD_LIMITS.MAX_ACTIVE_UPLOADS_GLOBAL
    ),
    idleTimeoutMs: readClampedPositiveInt(
      env.SOKO_UPLOAD_IDLE_TIMEOUT_MS,
      HARD_LIMITS.UPLOAD_IDLE_TIMEOUT_MS
    ),
    maxQuotaEntries: HARD_LIMITS.MAX_QUOTA_ENTRIES,
  };
}

function collectRawHeaderValues(req, targetName) {
  const lowerTarget = targetName.toLowerCase();
  const values = [];
  if (req && Array.isArray(req.rawHeaders)) {
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const name = String(req.rawHeaders[i] || '').toLowerCase();
      if (name === lowerTarget) values.push(String(req.rawHeaders[i + 1] ?? ''));
    }
    return values;
  }
  if (req && req.headers && req.headers[lowerTarget] !== undefined) {
    const val = req.headers[lowerTarget];
    if (Array.isArray(val)) return val.map(String);
    return [String(val)];
  }
  return values;
}

/**
 * Strictly parses Content-Length and rejects Transfer-Encoding smuggling/chunked uploads.
 * @returns {{ ok: true, length: number } | { ok: false, status: number, code: string, error: string }}
 */
function parseStrictContentLength(req, maxUploadBytes = HARD_LIMITS.MAX_UPLOAD_BYTES) {
  const teValues = collectRawHeaderValues(req, 'transfer-encoding');
  const clValues = collectRawHeaderValues(req, 'content-length');

  if (teValues.length > 0 && clValues.length > 0) {
    return {
      ok: false,
      status: 400,
      code: 'CONFLICTING_LENGTH_HEADERS',
      error: 'Conflicting Transfer-Encoding and Content-Length headers rejected.',
    };
  }
  if (teValues.length > 0) {
    return {
      ok: false,
      status: 411,
      code: 'LENGTH_REQUIRED',
      error: 'Chunked uploads are not accepted; provide an exact Content-Length header.',
    };
  }
  if (clValues.length === 0) {
    return {
      ok: false,
      status: 411,
      code: 'CONTENT_LENGTH_REQUIRED',
      error: 'Missing required Content-Length header.',
    };
  }
  if (clValues.length > 1) {
    return {
      ok: false,
      status: 400,
      code: 'DUPLICATE_CONTENT_LENGTH',
      error: 'Duplicate Content-Length headers rejected.',
    };
  }

  const trimmed = clValues[0].trim();
  if (!/^\d+$/.test(trimmed)) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_CONTENT_LENGTH',
      error: 'Content-Length must be a non-negative integer.',
    };
  }

  const length = Number(trimmed);
  if (!Number.isSafeInteger(length) || length < 0) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_CONTENT_LENGTH',
      error: 'Content-Length is outside safe integer range.',
    };
  }

  if (length > maxUploadBytes) {
    return {
      ok: false,
      status: 413,
      code: 'UPLOAD_TOO_LARGE',
      error: `Upload exceeds maximum allowed size of ${maxUploadBytes} bytes.`,
    };
  }

  return { ok: true, length };
}

/**
 * Validates optional x-checksum-sha256 header and ?sha256= query parameter.
 * @returns {{ ok: true, sha256: string | null } | { ok: false, status: number, code: string, error: string }}
 */
function validateUploadSha256(req, url) {
  const headerValues = collectRawHeaderValues(req, 'x-checksum-sha256');
  const queryValues = url && url.searchParams ? url.searchParams.getAll('sha256') : [];

  if (headerValues.length > 1 || queryValues.length > 1) {
    return {
      ok: false,
      status: 400,
      code: 'DUPLICATE_SHA256',
      error: 'Duplicate SHA-256 checksum parameters rejected.',
    };
  }

  const headerHash = headerValues.length === 1 ? headerValues[0].trim() : null;
  const queryHash = queryValues.length === 1 ? queryValues[0].trim() : null;

  if ((headerValues.length === 1 && !headerHash) || (queryValues.length === 1 && !queryHash)) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_SHA256',
      error: 'SHA-256 checksum parameter must not be blank.',
    };
  }

  if (headerHash && queryHash && headerHash.toLowerCase() !== queryHash.toLowerCase()) {
    return {
      ok: false,
      status: 400,
      code: 'CONFLICTING_SHA256',
      error: 'Conflicting X-Checksum-Sha256 header and sha256 query parameter.',
    };
  }

  const chosen = headerHash || queryHash;
  if (!chosen) return { ok: true, sha256: null };

  if (!/^[0-9a-fA-F]{64}$/.test(chosen)) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_SHA256',
      error: 'SHA-256 checksum must be exactly 64 hexadecimal characters.',
    };
  }

  return { ok: true, sha256: chosen.toLowerCase() };
}

function compareSha256TimingSafe(expectedHex, computedHex) {
  if (typeof expectedHex !== 'string' || typeof computedHex !== 'string') return false;
  if (!/^[0-9a-fA-F]{64}$/.test(expectedHex) || !/^[0-9a-fA-F]{64}$/.test(computedHex)) return false;
  const a = Buffer.from(expectedHex.toLowerCase(), 'hex');
  const b = Buffer.from(computedHex.toLowerCase(), 'hex');
  if (a.length !== 32 || b.length !== 32) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Synchronous, atomic per-device/global concurrency and daily UTC quota controller.
 */
function createUploadAdmissionController(policy = resolveUploadPolicy(), nowFn = () => Date.now()) {
  const maxDaily = policy.maxDailyBytesPerDevice;
  const maxPerDevice = policy.maxActivePerDevice;
  const maxGlobal = policy.maxActiveGlobal;
  const maxEntries = policy.maxQuotaEntries || HARD_LIMITS.MAX_QUOTA_ENTRIES;

  let activeGlobal = 0;
  const activeByDevice = new Map();
  // Map<deviceKey, { bucket: number, committed: number, reserved: number, lastUpdatedMs: number }>
  const dailyQuota = new Map();

  function getBucket(nowMs) {
    return Math.floor(nowMs / DAY_MS);
  }

  function pruneStale(currentBucket) {
    for (const [key, entry] of dailyQuota.entries()) {
      if (entry.bucket < currentBucket && entry.reserved === 0 && !activeByDevice.has(key)) {
        dailyQuota.delete(key);
      }
    }
  }

  function getOrCreateEntry(deviceKey, currentBucket, nowMs) {
    let entry = dailyQuota.get(deviceKey);
    if (!entry) {
      pruneStale(currentBucket);
      if (dailyQuota.size >= maxEntries) {
        return null;
      }
      entry = { bucket: currentBucket, committed: 0, reserved: 0, lastUpdatedMs: nowMs };
      dailyQuota.set(deviceKey, entry);
      return entry;
    }
    // Roll over bucket cleanly if no in-flight reservation from the prior day remains
    if (entry.bucket < currentBucket && entry.reserved === 0 && !activeByDevice.has(deviceKey)) {
      entry.bucket = currentBucket;
      entry.committed = 0;
    }
    entry.lastUpdatedMs = nowMs;
    return entry;
  }

  function tryReserve(deviceKey, bytes) {
    const nowMs = nowFn();
    const bucket = getBucket(nowMs);
    const devActive = activeByDevice.get(deviceKey) || 0;

    if (devActive >= maxPerDevice) {
      return {
        ok: false,
        status: 429,
        code: 'UPLOAD_LIMIT_DEVICE',
        error: 'An upload is already in progress for this device.',
      };
    }
    if (activeGlobal >= maxGlobal) {
      return {
        ok: false,
        status: 429,
        code: 'UPLOAD_LIMIT_GLOBAL',
        error: 'Maximum concurrent uploads reached.',
      };
    }

    const entry = getOrCreateEntry(deviceKey, bucket, nowMs);
    if (!entry) {
      return {
        ok: false,
        status: 429,
        code: 'UPLOAD_QUOTA_TABLE_FULL',
        error: 'Daily quota tracking table is full; retry later.',
      };
    }
    if (entry.committed + entry.reserved + bytes > maxDaily) {
      return {
        ok: false,
        status: 429,
        code: 'UPLOAD_QUOTA_EXCEEDED',
        error: `Daily upload quota exceeded (${maxDaily} bytes/day per device).`,
      };
    }

    entry.reserved += bytes;
    activeGlobal += 1;
    activeByDevice.set(deviceKey, devActive + 1);

    return {
      ok: true,
      reservation: {
        deviceKey,
        bucket: entry.bucket,
        bytes,
        settled: false,
      },
    };
  }

  function finalize(reservation, committed) {
    if (!reservation || reservation.settled) return;
    reservation.settled = true;

    activeGlobal = Math.max(0, activeGlobal - 1);
    const curDev = activeByDevice.get(reservation.deviceKey) || 0;
    if (curDev <= 1) activeByDevice.delete(reservation.deviceKey);
    else activeByDevice.set(reservation.deviceKey, curDev - 1);

    const entry = dailyQuota.get(reservation.deviceKey);
    if (!entry) return;

    if (entry.bucket === reservation.bucket) {
      entry.reserved = Math.max(0, entry.reserved - reservation.bytes);
      if (committed) {
        entry.committed += reservation.bytes;
      }
      const currentBucket = getBucket(nowFn());
      if (entry.bucket < currentBucket && entry.reserved === 0) {
        entry.bucket = currentBucket;
        entry.committed = 0;
      }
    }
  }

  return {
    tryReserve,
    commit(reservation) {
      finalize(reservation, true);
    },
    release(reservation) {
      finalize(reservation, false);
    },
    getStats() {
      return {
        activeGlobal,
        activeByDevice: Object.fromEntries(activeByDevice),
        quotaEntries: dailyQuota.size,
      };
    },
  };
}

/**
 * Ensures transfersDir exists, is a directory, and is not itself a symlink.
 * Returns the canonical realpath for safe containment checks.
 */
function ensureSafeTransfersDir(transfersDir) {
  fs.mkdirSync(transfersDir, { recursive: true });
  const stat = fs.lstatSync(transfersDir);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    const err = new Error('Transfer directory must be a real directory, not a symlink.');
    err.code = 'UNSAFE_TRANSFERS_DIR';
    throw err;
  }
  return fs.realpathSync(transfersDir);
}

/**
 * Opens a unique, private (0600), no-follow temp file inside transfersDir.
 */
function openUniqueTempFile(transfersDir, transferId) {
  const realTransfersDir = ensureSafeTransfersDir(transfersDir);
  const safeId = String(transferId || '').replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeId) {
    throw new Error('Invalid transferId for temp file creation');
  }
  const partFilename = `.soko-tmp-${safeId}.part`;
  const partPath = path.join(realTransfersDir, partFilename);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(partPath, flags, 0o600);
  try {
    const writeStream = fs.createWriteStream('', { fd, autoClose: true });
    return { fd, partFilename, partPath, writeStream, realTransfersDir };
  } catch (err) {
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(partPath); } catch {}
    throw err;
  }
}

/**
 * Generates regex-safe, URL-safe, NAME_MAX-safe collision candidate names:
 * attempt 0 -> "report.pdf", attempt 1 -> "report-1.pdf", etc.
 */
function buildCollisionCandidateName(cleanFilename, attempt) {
  if (typeof attempt === 'number' && attempt <= 0) return cleanFilename;
  const suffix = `-${attempt}`;
  const ext = path.extname(cleanFilename);
  let stem = cleanFilename.slice(0, cleanFilename.length - ext.length);
  if (!stem) {
    stem = 'file';
  }
  // Truncate stem (UTF-8 byte-safe) so stem + suffix + ext fits inside MAX_FILENAME_BYTES
  const extBytes = Buffer.byteLength(ext, 'utf8');
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  const maxStemBytes = Math.max(1, MAX_FILENAME_BYTES - extBytes - suffixBytes);
  while (Buffer.byteLength(stem, 'utf8') > maxStemBytes && stem.length > 1) {
    stem = stem.slice(0, -1);
  }
  // Avoid trailing dot before extension becoming ambiguous
  stem = stem.replace(/\.+$/, '') || 'file';
  if (DOS_RESERVED_RE.test(stem.split('.')[0])) {
    stem = `file-${stem}`;
  }
  return `${stem}${suffix}${ext}`;
}

/**
 * Race-safely publishes partPath into transfersDir without ever silently overwriting
 * an existing file or following a symlink. Sets 0o644 non-executable mode before publish.
 *
 * Uses atomic fs.linkSync + fs.unlinkSync (fails with EEXIST on existing files and
 * dangling symlinks). Falls back to COPYFILE_EXCL only when hard links are unsupported.
 */
function finalizeUploadedFileSafe(partPath, transfersDir, cleanFilename, options = {}) {
  const fsImpl = options.fsImpl || fs;
  const realTransfersDir = ensureSafeTransfersDir(transfersDir);

  const tmpStat = fsImpl.lstatSync(partPath);
  if (tmpStat.isSymbolicLink() || !tmpStat.isFile()) {
    const err = new Error('Upload temporary file is not a regular file.');
    err.code = 'UNSAFE_TEMP_FILE';
    throw err;
  }

  // Enforce non-executable permissions BEFORE linking into final directory
  try { fsImpl.chmodSync(partPath, 0o644); } catch {}

  const publishOnce = (candidatePath) => {
    try {
      fsImpl.linkSync(partPath, candidatePath);
      try { fsImpl.unlinkSync(partPath); } catch {}
      return true;
    } catch (err) {
      if (err && err.code === 'EEXIST') return false;
      if (!err || !LINK_FALLBACK_CODES.has(err.code)) throw err;

      // Fallback for filesystems without hard-link support (e.g. FAT32/exFAT/EXDEV).
      // Use O_EXCL | O_NOFOLLOW open so we never unlink or overwrite a pre-existing file on error.
      const dstFlags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
      let dstFd;
      try {
        dstFd = fsImpl.openSync(candidatePath, dstFlags, 0o644);
      } catch (openErr) {
        if (openErr && openErr.code === 'EEXIST') return false;
        throw openErr;
      }
      try {
        const buf = fsImpl.readFileSync(partPath);
        fsImpl.writeFileSync(dstFd, buf);
      } catch (copyErr) {
        try { fsImpl.closeSync(dstFd); } catch {}
        try { fsImpl.unlinkSync(candidatePath); } catch {}
        throw copyErr;
      }
      try { fsImpl.closeSync(dstFd); } catch {}
      try { fsImpl.chmodSync(candidatePath, 0o644); } catch {}
      try { fsImpl.unlinkSync(partPath); } catch {}
      return true;
    }
  };

  for (let attempt = 0; attempt <= MAX_COLLISION_ATTEMPTS; attempt++) {
    const candidateName = buildCollisionCandidateName(cleanFilename, attempt);
    const candidatePath = path.join(realTransfersDir, candidateName);
    if (publishOnce(candidatePath)) {
      return { finalFilename: candidateName, finalPath: candidatePath, collided: attempt > 0 };
    }
  }

  // Final bounded random-suffix fallback if >1000 sequential collisions exist
  for (let i = 0; i < 5; i++) {
    const randSuffix = crypto.randomBytes(4).toString('hex');
    const candidateName = buildCollisionCandidateName(cleanFilename, randSuffix);
    const candidatePath = path.join(realTransfersDir, candidateName);
    if (publishOnce(candidatePath)) {
      return { finalFilename: candidateName, finalPath: candidatePath, collided: true };
    }
  }

  const err = new Error('Unable to allocate a unique destination filename.');
  err.code = 'COLLISION_EXHAUSTED';
  throw err;
}

/**
 * Removes orphaned `.soko-tmp-*.part` regular files left behind by prior crashes.
 * Never removes symlinks, directories, or arbitrary user `*.part` files.
 */
function cleanupOrphanedUploadTemps(transfersDir) {
  let removed = 0;
  if (!fs.existsSync(transfersDir)) return removed;
  let dirStat;
  try {
    dirStat = fs.lstatSync(transfersDir);
  } catch {
    return removed;
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return removed;

  let entries = [];
  try {
    entries = fs.readdirSync(transfersDir);
  } catch {
    return removed;
  }

  for (const name of entries) {
    if (!UPLOAD_TEMP_RE.test(name)) continue;
    const fullPath = path.join(transfersDir, name);
    try {
      const stat = fs.lstatSync(fullPath);
      if (!stat.isSymbolicLink() && stat.isFile()) {
        fs.unlinkSync(fullPath);
        removed++;
      }
    } catch {}
  }
  return removed;
}

module.exports = {
  HARD_LIMITS,
  UPLOAD_TEMP_RE,
  readClampedPositiveInt,
  resolveUploadPolicy,
  parseStrictContentLength,
  validateUploadSha256,
  compareSha256TimingSafe,
  createUploadAdmissionController,
  ensureSafeTransfersDir,
  openUniqueTempFile,
  buildCollisionCandidateName,
  finalizeUploadedFileSafe,
  cleanupOrphanedUploadTemps,
};
