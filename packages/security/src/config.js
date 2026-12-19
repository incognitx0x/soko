/**
 * Configuration and path resolution for Soko Security subsystem.
 * Follows standard OS directory specifications:
 * - Linux: $XDG_CONFIG_HOME/soko (fallback ~/.config/soko)
 * - Windows: %APPDATA%\soko (fallback ~/.config/soko or ~/AppData/Roaming/soko)
 * - macOS: ~/Library/Application Support/soko
 */

const path = require('path');
const os = require('os');
const fs = require('fs');
const crypto = require('crypto');

const DEFAULT_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const DEFAULT_PORT = 8766;

// Rate limiting thresholds
const RATE_LIMIT_CONFIG = {
  STAGE_1_ATTEMPTS: 3,       // After 3 failed attempts: 15s delay
  STAGE_1_DELAY_MS: 15000,
  STAGE_2_ATTEMPTS: 5,       // After 5 failed attempts: 60s cooldown
  STAGE_2_DELAY_MS: 60000,
  STAGE_3_ATTEMPTS: 10,      // After 10 failed attempts: 10 min IP block & regenerate PIN
  STAGE_3_BLOCK_MS: 600000,
  CLEANUP_INTERVAL_MS: 300000, // Clean stale records every 5 mins
  RECORD_TTL_MS: 3600000,      // Prune inactive records after 1 hour
  MAX_RECORDS: 1024,           // Bounded memory cap against LAN IP-spray OOM
};

/**
 * Constant-time string comparison using SHA-256 digests so neither content nor length leaks.
 */
function safeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

/**
 * Ensures dir exists, is NOT a symlink, is a real directory, and is mode 0700 on POSIX.
 */
function ensurePrivateDir(customDir) {
  const dir = customDir || resolveConfigDir();
  let st = null;
  try {
    st = fs.lstatSync(dir);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (!st) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    st = fs.lstatSync(dir);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    const err = new Error(`Refusing to use non-directory or symlinked config dir: ${dir}`);
    err.code = 'UNSAFE_CONFIG_DIR';
    throw err;
  }
  if (os.platform() !== 'win32') {
    fs.chmodSync(dir, 0o700);
    const verified = fs.lstatSync(dir);
    if ((verified.mode & 0o077) !== 0) {
      const err = new Error(`Config dir permissions too permissive (${(verified.mode & 0o777).toString(8)}): ${dir}`);
      err.code = 'INSECURE_PERMISSIONS';
      throw err;
    }
  }
  return dir;
}

/**
 * Verifies a regular (non-symlink) file and enforces mode 0600 on POSIX.
 */
function assertPrivateRegularFile(filePath, tighten = true) {
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    const err = new Error(`Refusing to access symlink or non-regular file: ${filePath}`);
    err.code = 'UNSAFE_SECRET_FILE';
    throw err;
  }
  if (os.platform() !== 'win32') {
    if (tighten && (st.mode & 0o077) !== 0) {
      fs.chmodSync(filePath, 0o600);
    }
    const verified = fs.lstatSync(filePath);
    if ((verified.mode & 0o077) !== 0) {
      const err = new Error(`Secret file permissions too permissive (${(verified.mode & 0o777).toString(8)}): ${filePath}`);
      err.code = 'INSECURE_PERMISSIONS';
      throw err;
    }
  }
  return st;
}

/**
 * Atomically writes a private file (mode 0600 on POSIX) using O_EXCL | O_NOFOLLOW temp creation.
 */
function atomicWritePrivateFile(filePath, content) {
  const dir = path.dirname(filePath);
  ensurePrivateDir(dir);
  try {
    const destStat = fs.lstatSync(filePath);
    if (destStat.isSymbolicLink() || !destStat.isFile()) {
      const err = new Error(`Refusing to overwrite symlink or non-regular file: ${filePath}`);
      err.code = 'UNSAFE_SECRET_FILE';
      throw err;
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  const tmpPath = `${filePath}.tmp.${crypto.randomBytes(12).toString('hex')}`;
  const openFlags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(tmpPath, openFlags, 0o600);
    const buf = Buffer.from(content, 'utf8');
    fs.writeFileSync(fd, buf);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    if (os.platform() !== 'win32') {
      fs.chmodSync(tmpPath, 0o600);
    }
    fs.renameSync(tmpPath, filePath);
    assertPrivateRegularFile(filePath, true);
  } catch (err) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

/**
 * Resolves the root configuration directory for Soko according to OS conventions.
 * If SOKO_CONFIG_DIR environment variable is set, it takes precedence.
 */
function resolveConfigDir() {
  if (process.env.SOKO_CONFIG_DIR) {
    return path.resolve(process.env.SOKO_CONFIG_DIR);
  }

  const platform = os.platform();
  const home = os.homedir();

  if (platform === 'win32') {
    const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
    return path.join(appData, 'soko');
  } else if (platform === 'darwin') {
    return path.join(home, 'Library', 'Application Support', 'soko');
  }

  // Linux and other POSIX systems (XDG Base Directory specification)
  const xdgConfig = process.env.XDG_CONFIG_HOME || path.join(home, '.config');
  return path.join(xdgConfig, 'soko');
}

/**
 * Ensures the configuration directory exists with strict permissions (0700 on POSIX).
 */
function ensureConfigDir(customDir) {
  return ensurePrivateDir(customDir);
}

/**
 * Returns canonical file paths for security artifacts.
 */
function getSecurityPaths(customConfigDir) {
  const configDir = customConfigDir || resolveConfigDir();
  return {
    configDir,
    trustStorePath: path.join(configDir, 'trust_store.json'),
    certsDir: path.join(configDir, 'certs'),
    certPath: path.join(configDir, 'certs', 'bridge_cert.pem'),
    keyPath: path.join(configDir, 'certs', 'bridge_key.pem'),
  };
}

module.exports = {
  DEFAULT_TOKEN_TTL_MS,
  DEFAULT_PORT,
  RATE_LIMIT_CONFIG,
  safeEqualStrings,
  resolveConfigDir,
  ensureConfigDir,
  ensurePrivateDir,
  assertPrivateRegularFile,
  atomicWritePrivateFile,
  getSecurityPaths,
};
