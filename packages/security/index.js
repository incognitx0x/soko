/**
 * @soko/security
 * 
 * Production-ready Zero-Trust Security, TLS Engine, PIN Rate Limiting,
 * OS-standard Trust Store, CORS/Host Hardening, and Bearer Token Rotation.
 */

const {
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
} = require('./src/config');

const {
  TrustStore,
  REMOTE_CAPABILITIES,
  ENFORCED_REMOTE_CAPABILITIES,
  RESERVED_REMOTE_CAPABILITIES,
  DEFAULT_DEVICE_SCOPES,
} = require('./src/trustStore');
const { RateLimiter, FixedWindowLimiter } = require('./src/rateLimiter');
const { CorsHardener } = require('./src/corsHardener');
const { TokenManager } = require('./src/tokenManager');
const { TlsEngine } = require('./src/tlsEngine');
const cryptoSubsystem = require('./src/crypto');

module.exports = {
  // Constants
  DEFAULT_TOKEN_TTL_MS,
  DEFAULT_PORT,
  RATE_LIMIT_CONFIG,
  REMOTE_CAPABILITIES,
  ENFORCED_REMOTE_CAPABILITIES,
  RESERVED_REMOTE_CAPABILITIES,
  DEFAULT_DEVICE_SCOPES,

  // Path resolution & private file helpers
  safeEqualStrings,
  resolveConfigDir,
  ensureConfigDir,
  ensurePrivateDir,
  assertPrivateRegularFile,
  atomicWritePrivateFile,
  getSecurityPaths,

  // Core Security Classes
  TrustStore,
  RateLimiter,
  FixedWindowLimiter,
  CorsHardener,
  TokenManager,
  TlsEngine,

  // Modular Cryptography Engine
  ...cryptoSubsystem,
  crypto: cryptoSubsystem,
};
