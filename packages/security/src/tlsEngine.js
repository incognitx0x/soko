/** Persistent bridge TLS identity. A changed certificate requires explicit re-enrollment. */
const fs = require('fs');
const path = require('path');
const os = require('os');
const net = require('net');
const crypto = require('crypto');
const tls = require('tls');
const { spawnSync } = require('child_process');
const { ensureConfigDir, getSecurityPaths } = require('./config');

const RENEWAL_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

function pathExists(filePath) {
  try { fs.lstatSync(filePath); return true; }
  catch (error) { if (error.code === 'ENOENT') return false; throw error; }
}

function assertRegularFile(filePath) {
  const stat = fs.lstatSync(filePath);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error(`TLS identity path must be a regular file: ${filePath}`);
  }
}

function readCertificatePair(certPath, keyPath) {
  assertRegularFile(certPath);
  assertRegularFile(keyPath);
  const cert = fs.readFileSync(certPath, 'utf8');
  const key = fs.readFileSync(keyPath, 'utf8');
  const x509 = new crypto.X509Certificate(cert);
  const privateKey = crypto.createPrivateKey(key);
  const now = Date.now();
  if (new Date(x509.validFrom).getTime() > now || new Date(x509.validTo).getTime() <= now + RENEWAL_WINDOW_MS) {
    throw new Error('TLS certificate is expired, not yet valid, or needs explicit renewal within seven days');
  }
  if (!x509.checkPrivateKey(privateKey) || !x509.verify(x509.publicKey) || x509.issuer !== x509.subject) {
    throw new Error('TLS certificate and private key are mismatched or certificate is not self-signed');
  }
  if (!x509.checkHost('localhost') || !x509.checkIP('127.0.0.1') || !x509.checkIP('::1')) {
    throw new Error('TLS certificate lacks required loopback subject alternative names');
  }
  const secureContext = tls.createSecureContext({ key, cert });
  return { cert, key, fingerprint: `SHA256:${x509.fingerprint256}`, secureContext };
}

class TlsEngine {
  constructor(options = {}) {
    this.configDir = ensureConfigDir(options.configDir);
    this.paths = getSecurityPaths(this.configDir);
    this.getLocalIps = options.getLocalIps || (() => []);
    this.cert = null;
    this.key = null;
    this.fingerprint = null;
    this.secureContext = null;
  }

  initialize() {
    const { certsDir, certPath, keyPath } = this.paths;
    if (pathExists(certsDir)) {
      const stat = fs.lstatSync(certsDir);
      if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('TLS certificate directory must be a real directory');
      if (os.platform() !== 'win32') fs.chmodSync(certsDir, 0o700);
    } else {
      fs.mkdirSync(certsDir, { recursive: true, mode: 0o700 });
    }
    const hasCert = pathExists(certPath);
    const hasKey = pathExists(keyPath);
    if (hasCert !== hasKey) throw new Error('Incomplete TLS identity; restore certificate and key together');
    if (!hasCert) {
      this.generateCertificate();
    } else {
      this._ensureKeyPermissions(keyPath);
      Object.assign(this, readCertificatePair(certPath, keyPath));
    }
    return { cert: this.cert, key: this.key, fingerprint: this.fingerprint };
  }

  generateCertificate() {
    const { certPath, keyPath, certsDir } = this.paths;
    if (pathExists(certPath) || pathExists(keyPath)) {
      throw new Error('TLS identity already exists; renewal requires explicit re-enrollment');
    }
    const ips = this.getLocalIps();
    const sanList = ['DNS:localhost', 'IP:127.0.0.1', 'IP:::1'];
    for (const ip of ips) {
      if (net.isIP(ip) !== 4) throw new Error('Invalid LAN IPv4 address for TLS certificate');
      if (!sanList.includes(`IP:${ip}`)) sanList.push(`IP:${ip}`);
    }
    const suffix = crypto.randomBytes(12).toString('hex');
    const stagedCert = path.join(certsDir, `.bridge_cert.${suffix}.tmp`);
    const stagedKey = path.join(certsDir, `.bridge_key.${suffix}.tmp`);
    try {
      const result = spawnSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', stagedKey,
        '-out', stagedCert, '-days', '365', '-subj', '/CN=Soko Universal Bridge',
        '-addext', `subjectAltName=${sanList.join(',')}`,
      ], { stdio: 'ignore', timeout: 10000 });
      if (result.error || result.status !== 0) throw new Error('OpenSSL certificate generation failed');
      this._ensureKeyPermissions(stagedKey);
      const identity = readCertificatePair(stagedCert, stagedKey);
      const x509 = new crypto.X509Certificate(identity.cert);
      for (const ip of ips) {
        if (!x509.checkIP(ip)) throw new Error('Generated certificate lacks LAN IP subject alternative name');
      }
      if (pathExists(certPath) || pathExists(keyPath)) throw new Error('TLS identity appeared during generation');
      fs.renameSync(stagedKey, keyPath);
      fs.renameSync(stagedCert, certPath);
      Object.assign(this, identity);
    } finally {
      for (const file of [stagedCert, stagedKey]) {
        if (pathExists(file)) fs.unlinkSync(file);
      }
    }
  }

  _ensureKeyPermissions(keyPath) {
    assertRegularFile(keyPath);
    if (os.platform() !== 'win32') fs.chmodSync(keyPath, 0o600);
  }

  getFingerprint() { return this.fingerprint; }
  getCert() { return this.cert; }
  getKey() { return this.key; }
  getSecureContext() { return this.secureContext; }

  /**
   * Peeks the initial byte of an incoming raw TCP socket to determine whether it is
   * a TLS ClientHello (0x16) or plaintext HTTP (ASCII 'G', 'P', 'H', etc.).
   * Dispatches accordingly to httpsServer or httpServer.
   * 
   * @param {import('net').Socket} rawSocket
   * @param {import('http').Server} httpServer
   * @param {import('https').Server} httpsServer
   * @param {Object} [options]
   * @param {number} [options.firstByteTimeoutMs=5000]
   */
  multiplexSocket(rawSocket, httpServer, httpsServer, options = {}) {
    if (!rawSocket || rawSocket.destroyed) return;
    const timeoutMs = Number.isInteger(options.firstByteTimeoutMs) && options.firstByteTimeoutMs > 0
      ? options.firstByteTimeoutMs
      : 5000;
    let settled = false;

    const cleanup = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rawSocket.removeListener('data', onFirstByte);
      rawSocket.removeListener('error', onEarlyError);
      rawSocket.removeListener('close', cleanup);
    };

    const onEarlyError = () => {
      cleanup();
      if (!rawSocket.destroyed) rawSocket.destroy();
    };

    const onFirstByte = (chunk) => {
      cleanup();
      if (rawSocket.destroyed || !chunk || chunk.length === 0) {
        if (!rawSocket.destroyed) rawSocket.destroy();
        return;
      }
      rawSocket.pause();
      rawSocket.unshift(chunk);
      // Byte 0x16 (22 decimal) is the TLS Record Type for Handshake (ClientHello)
      if (chunk[0] === 0x16 && httpsServer) {
        httpsServer.emit('connection', rawSocket);
      } else {
        httpServer.emit('connection', rawSocket);
      }
      process.nextTick(() => {
        if (!rawSocket.destroyed) {
          rawSocket.resume();
        }
      });
    };

    const timer = setTimeout(() => {
      if (settled) return;
      cleanup();
      if (!rawSocket.destroyed) rawSocket.destroy();
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    rawSocket.once('data', onFirstByte);
    rawSocket.once('error', onEarlyError);
    rawSocket.once('close', cleanup);
  }
}

module.exports = { TlsEngine };
