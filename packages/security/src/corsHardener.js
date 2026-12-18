/**
 * Strict CORS & Host Header Hardener.
 * 
 * Protects Soko Bridge HTTP endpoints against:
 * - Cross-Site Request Forgery (CSRF) & malicious website intranet probing
 * - DNS Rebinding Attacks (forbids foreign Host headers)
 * - Wildcard CORS origin leakage ('*' replaced with explicit validated origins)
 */

class CorsHardener {
  /**
   * @param {Object} options
   * @param {number} [options.port] - Server port
   * @param {() => string[]} [options.getLocalIps] - Function returning local network IPv4 addresses
   */
  constructor(options = {}) {
    this.port = options.port || 8766;
    this.getLocalIps = options.getLocalIps || (() => []);
  }

  setPort(port) {
    this.port = port;
  }

  /**
   * Validates the incoming Host header to defend against DNS rebinding.
   * Allowed:
   * - localhost(:port)?
   * - 127.0.0.1(:port)?
   * - [::1](:port)?
   * - <Local_Network_IP>(:port)?
   * @param {string} hostHeader
   * @returns {boolean}
   */
  isHostAllowed(hostHeader) {
    if (!hostHeader) return true; // Native requests or internal sockets without Host header
    const cleanHost = hostHeader.trim().toLowerCase();

    // Remove port suffix if present
    const hostWithoutPort = cleanHost.replace(/:\d+$/, '');

    // Check standard loopback
    if (
      hostWithoutPort === 'localhost' ||
      hostWithoutPort === '127.0.0.1' ||
      hostWithoutPort === '::1' ||
      hostWithoutPort === '[::1]'
    ) {
      return true;
    }

    // Check detected host network interfaces
    const localIps = this.getLocalIps();
    for (const ip of localIps) {
      if (hostWithoutPort === ip.toLowerCase()) {
        return true;
      }
    }

    return false;
  }

  /**
   * Parses and strictly validates a single Host header value against the allowed
   * hostnames and actual bound listener port (RFC 9110 / DNS-rebinding defense).
   * @param {string} hostHeader
   * @param {number} boundPort
   * @param {Object} [options]
   * @param {'http'|'https'} [options.scheme='http']
   * @param {boolean} [options.loopbackOnly=true]
   * @param {string[]} [options.allowedHosts]
   * @returns {boolean}
   */
  isStrictHostAllowed(hostHeader, boundPort, options = {}) {
    if (typeof hostHeader !== 'string' || hostHeader.length === 0) return false;
    if (/[\s\x00-\x1f\x7f@/?#\\]/.test(hostHeader)) return false;

    const portNum = Number(boundPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;

    const scheme = options.scheme === 'https' ? 'https' : 'http';
    const defaultPort = scheme === 'https' ? 443 : 80;
    const lower = hostHeader.toLowerCase();

    let hostname;
    let effectivePort;

    if (lower.startsWith('[')) {
      const closeIdx = lower.indexOf(']');
      if (closeIdx === -1) return false;
      hostname = lower.slice(0, closeIdx + 1);
      const rest = lower.slice(closeIdx + 1);
      if (rest.length === 0) {
        effectivePort = defaultPort;
      } else if (rest.startsWith(':')) {
        const portStr = rest.slice(1);
        if (!/^[1-9][0-9]{0,4}$/.test(portStr)) return false;
        effectivePort = Number(portStr);
      } else {
        return false;
      }
    } else {
      const firstColon = lower.indexOf(':');
      if (firstColon === -1) {
        hostname = lower;
        effectivePort = defaultPort;
      } else {
        if (lower.indexOf(':', firstColon + 1) !== -1) return false;
        hostname = lower.slice(0, firstColon);
        const portStr = lower.slice(firstColon + 1);
        if (!/^[1-9][0-9]{0,4}$/.test(portStr)) return false;
        effectivePort = Number(portStr);
      }
    }

    if (!hostname || effectivePort < 1 || effectivePort > 65535 || effectivePort !== portNum) {
      return false;
    }

    const allowedHosts = new Set(['127.0.0.1', 'localhost', '[::1]']);
    if (Array.isArray(options.allowedHosts)) {
      for (const h of options.allowedHosts) {
        if (typeof h === 'string' && h.trim()) {
          const norm = h.trim().toLowerCase();
          allowedHosts.add(norm.includes(':') && !norm.startsWith('[') ? `[${norm}]` : norm);
        }
      }
    } else if (options.loopbackOnly === false) {
      for (const ip of this.getLocalIps()) {
        if (typeof ip === 'string' && ip.trim()) {
          const norm = ip.trim().toLowerCase();
          allowedHosts.add(norm.includes(':') && !norm.startsWith('[') ? `[${norm}]` : norm);
        }
      }
    }

    return allowedHosts.has(hostname);
  }

  /**
   * Strictly validates an Origin header for WebSocket upgrades.
   * Absent Origin is permitted for native/CLI clients (absence grants no authority).
   * Present Origin must canonically match the bridge scheme, allowed host, and bound port.
   * @param {string | undefined} origin
   * @param {Object} options
   * @param {'http'|'https'} [options.scheme='http']
   * @param {number} options.boundPort
   * @param {boolean} [options.loopbackOnly=true]
   * @param {string[]} [options.allowedHosts]
   * @param {boolean} [options.allowDevOrigins=false]
   * @param {boolean} [options.allowElectronFileOrigin=false]
   * @returns {boolean}
   */
  isStrictOriginAllowed(origin, options = {}) {
    if (origin === undefined) return true;
    if (typeof origin !== 'string' || origin.length === 0) return false;
    if (/[\s\x00-\x1f\x7f]/.test(origin)) return false;

    const scheme = options.scheme === 'https' ? 'https' : 'http';
    const loopbackOnly = options.loopbackOnly !== false;
    const portNum = Number(options.boundPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;

    // Temporary desktop-only compatibility: packaged Electron loads renderer via file://
    // and connects over loopback TLS (wss://). Removed in Step 14 once Electron leaves file://.
    if (
      (origin === 'file://' || origin === 'null') &&
      scheme === 'https' &&
      loopbackOnly &&
      options.allowElectronFileOrigin === true
    ) {
      return true;
    }

    if (origin === 'null' || origin.startsWith('file://')) return false;

    let url;
    try {
      url = new URL(origin);
    } catch {
      return false;
    }

    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
    // Require exact canonical origin (blocks paths, trailing slashes, credentials, whitespace, casing tricks)
    if (url.origin !== origin) return false;

    // Opt-in local Vite dev origin for loopback plaintext development only
    if (
      options.allowDevOrigins === true &&
      loopbackOnly &&
      scheme === 'http' &&
      (origin === 'http://localhost:5173' || origin === 'http://127.0.0.1:5173')
    ) {
      return true;
    }

    const expectedProtocol = scheme === 'https' ? 'https:' : 'http:';
    if (url.protocol !== expectedProtocol) return false;

    const rawHost = url.hostname.toLowerCase();
    const hostname = rawHost.includes(':') && !rawHost.startsWith('[') ? `[${rawHost}]` : rawHost;
    const effectivePort = url.port ? Number(url.port) : (scheme === 'https' ? 443 : 80);
    if (effectivePort !== portNum) return false;

    const allowedHosts = new Set(['127.0.0.1', 'localhost', '[::1]']);
    if (Array.isArray(options.allowedHosts)) {
      for (const h of options.allowedHosts) {
        if (typeof h === 'string' && h.trim()) {
          const norm = h.trim().toLowerCase();
          allowedHosts.add(norm.includes(':') && !norm.startsWith('[') ? `[${norm}]` : norm);
        }
      }
    } else if (!loopbackOnly) {
      for (const ip of this.getLocalIps()) {
        if (typeof ip === 'string' && ip.trim()) {
          const norm = ip.trim().toLowerCase();
          allowedHosts.add(norm.includes(':') && !norm.startsWith('[') ? `[${norm}]` : norm);
        }
      }
    }

    return allowedHosts.has(hostname);
  }

  /**
   * Validates WebSocket upgrade Host and Origin headers, including duplicate-header
   * detection via rawHeaders to defeat HTTP request-smuggling bypasses.
   * @param {import('http').IncomingMessage} req
   * @param {Object} options
   * @returns {{ allowed: boolean, status?: number, reason?: string }}
   */
  validateUpgradeRequest(req, options = {}) {
    let hostValues = [];
    let originValues = [];

    if (req && Array.isArray(req.rawHeaders)) {
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const name = String(req.rawHeaders[i] || '').toLowerCase();
        const val = req.rawHeaders[i + 1];
        if (name === 'host') hostValues.push(val);
        else if (name === 'origin') originValues.push(val);
      }
    } else if (req && req.headers) {
      if (req.headers.host !== undefined) hostValues = [req.headers.host];
      if (req.headers.origin !== undefined) originValues = [req.headers.origin];
    }

    if (hostValues.length !== 1) {
      return { allowed: false, status: 400, reason: 'Bad Request: Missing or duplicate Host header' };
    }

    const boundPort = options.boundPort ?? this.port;
    if (!this.isStrictHostAllowed(hostValues[0], boundPort, options)) {
      return { allowed: false, status: 400, reason: 'Bad Request: Invalid Host header' };
    }

    if (originValues.length > 1) {
      return { allowed: false, status: 403, reason: 'Forbidden: Duplicate Origin header' };
    }

    const origin = originValues.length === 1 ? originValues[0] : undefined;
    if (!this.isStrictOriginAllowed(origin, { ...options, boundPort })) {
      return { allowed: false, status: 403, reason: 'Forbidden: Untrusted Origin header' };
    }

    return { allowed: true };
  }

  /**
   * Validates whether an incoming Origin header is permitted.
   * Allowed:
   * - No Origin (native desktop apps, Electron main, curl, mobile native webview, same-origin)
   * - localhost / 127.0.0.1 with any port (dev tools, Vite, web HUD)
   * - tauri://localhost or http://tauri.localhost
   * - null (sandboxed local iframe)
   * - file:// (local html preview)
   * - Origins whose host matches a verified local network IP
   * - Origin belonging to a paired device presenting a valid Bearer token
   * @param {string | undefined} origin
   * @param {Object} [context]
   * @param {boolean} [context.hasValidBearerToken]
   * @returns {boolean}
   */
  isOriginAllowed(origin, context = {}) {
    if (!origin) return true; // No Origin header -> allowed native/internal request

    const cleanOrigin = origin.trim();

    // Sandboxed / local schemes
    if (
      cleanOrigin === 'null' ||
      cleanOrigin.startsWith('file://') ||
      cleanOrigin === 'tauri://localhost' ||
      cleanOrigin === 'http://tauri.localhost' ||
      cleanOrigin === 'https://tauri.localhost' ||
      cleanOrigin === 'https://appassets.androidplatform.net'
    ) {
      return true;
    }

    try {
      const url = new URL(cleanOrigin);
      const host = url.hostname.toLowerCase();

      // Loopback
      if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
        return true;
      }

      // Local network interfaces
      const localIps = this.getLocalIps();
      for (const ip of localIps) {
        if (host === ip.toLowerCase()) {
          return true;
        }
      }

      // If companion IP matches client socket and presents valid bearer token
      if (context.companionIp && host === context.companionIp.toLowerCase()) {
        return true;
      }
    } catch {}

    return false;
  }

  /**
   * Generates secure CORS response headers based on request validation.
   * @param {import('http').IncomingMessage} req
   * @param {Object} [context]
   * @returns {Record<string, string>}
   */
  getCorsHeaders(req, context = {}) {
    const origin = req.headers['origin'];
    const headers = {
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, X-Checksum-Sha256, Content-Length, Authorization, x-simulate-remote-ip, *',
      'Access-Control-Allow-Credentials': 'true',
      'Vary': 'Origin',
    };

    if (origin && this.isOriginAllowed(origin, context)) {
      headers['Access-Control-Allow-Origin'] = origin;
    } else if (!origin) {
      // For non-browser or same-origin requests, echo localhost for dev compatibility
      headers['Access-Control-Allow-Origin'] = `http://127.0.0.1:${this.port}`;
    } else {
      // Disallowed origin: do not set Allow-Origin header!
    }

    return headers;
  }

  /**
   * Preflight request handler. Returns true if request was handled.
   * @param {import('http').IncomingMessage} req
   * @param {import('http').ServerResponse} res
   * @param {Object} [context]
   * @returns {boolean}
   */
  handlePreflight(req, res, context = {}) {
    if (req.method !== 'OPTIONS') return false;

    const origin = req.headers['origin'];
    if (origin && !this.isOriginAllowed(origin, context)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden: CORS origin rejected by security policy', code: 403 }));
      return true;
    }

    const corsHeaders = this.getCorsHeaders(req, context);
    res.writeHead(204, corsHeaders);
    res.end();
    return true;
  }

  /**
   * Verifies both Host and Origin headers. If invalid, sends error response and returns false.
   * @param {import('http').IncomingMessage} req
   * @param {import('http').ServerResponse} res
   * @param {Object} [context]
   * @returns {boolean} true if request is valid, false if rejected
   */
  validateRequest(req, res, context = {}) {
    // 1. Host header validation (DNS rebinding defense)
    const host = req.headers['host'];
    if (host && !this.isHostAllowed(host)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          error: 'Bad Request: Invalid Host header (DNS Rebinding Protection)',
          code: 400,
          host,
        })
      );
      return false;
    }

    // 2. Origin header validation
    const origin = req.headers['origin'];
    if (origin && !this.isOriginAllowed(origin, context)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          error: 'Forbidden: Untrusted Cross-Origin Request Blocked by Soko Security Guardrails',
          code: 403,
          origin,
        })
      );
      return false;
    }

    return true;
  }
}

module.exports = { CorsHardener };
