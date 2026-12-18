# Production readiness remediation plan

Created: 2026-12-08. Source: `audits/production_readiness.md` (2026-11-17).

## Execution contract

- The initial run created the plan only. Current execution status is recorded in Progress and handoff below.
- Each subsequent run works on **exactly one numbered step**, including its implementation, relevant tests, and progress entry. Stop after that step; never automatically start the next.
- Start with the next pending step whose prerequisites are complete. Revalidate its finding against current code before editing. If already resolved, record evidence and stop that run.
- If a step is too large, divide it into named substeps in this document before implementing; execute only one substep per run. Do not expand into adjacent fixes.
- If blocked, record the exact dependency and leave the step blocked. Do not silently skip to another step in the same run. A later run may select an independent step with a recorded reason.
- Use `agy` for bounded simple tasks such as approved-file inventories, documentation checks, and focused test summaries. Give it an explicit scope and inspect its output. Keep security design, key handling, and acceptance decisions with the primary agent. Do not give it secrets. The user authorized this audit to be sent to agy's configured model for Step 01; that inventory succeeded. Automatic approval review rejected expanding that payload to repository source/workflows/tests, which were inspected locally instead.
- Preserve unrelated changes. Use temporary trust stores, upload directories, and isolated ports for tests; inspect test setup before running suites that may touch host services.
- Completion requires observed acceptance evidence. A passing static assertion alone does not prove a network security control. Record unavailable platform checks as pending, not passed.
- Do not rewrite repository history, rotate a shipped identity, publish releases, or change external account settings during ordinary implementation runs. Prepare concrete procedures and obtain any required authorization for those distinct actions.
- No production release until all applicable release gates below pass. Partial remediation does not establish readiness.

## Current evidence and uncertainty

The working tree was clean before this plan. `audits` links to ignored `extra_audits`; this plan lives under `docs` so it can be versioned. Spot checks still find tracked signing material, query-token authentication, a process-wide replay counter, the custom WebSocket server, `csp: null`, and workflow `npm install` commands. No application, tests, release build, or dependency scan was run during planning. The original audit is historical evidence: runtime claims and all other findings remain to be revalidated.

Electron is the desktop package entry point, but Tauri configuration and dependencies remain. Actual distribution scope, Android signing continuity, existing client trust behavior, and supported platforms need evidence in Step 01.

## Ordered steps

Steps 01–02 and 04 are complete; Step 03 recovery remains in progress; Steps 05–22 are pending. Dependencies are cumulative in the default sequence; explicit dependencies identify especially important boundaries. See [the initial baseline](PRODUCTION_READINESS_BASELINE.md) before relying on historical audit claims: WebSocket buffering/masking and macOS release configuration have changed. Later progress entries record changes since that baseline.

### 01 — Establish the current baseline and release scope

Scope: audit evidence, `package.json`, desktop/mobile build configuration, workflows, and test harnesses.

1. Map every audit ID to current code and classify confirmed, resolved with evidence, or needing runtime validation. Include the unnumbered issues covered below.
2. Inventory shipped shells/platforms, signing certificate fingerprints from public artifacts, distribution channels, and client protocol versions. Record unknowns; never infer that the old signing key is unused.
3. Inspect test isolation, then run relevant existing baseline checks and record commands, environment, failures, and unavailable tooling. Establish which tests exercise behavior versus source text.

Done when: a baseline and support matrix exist, failures are separated from new regressions, and identity/platform decisions needed later are explicit. Do not fix baseline failures in this step.

### 02 — Remove insecure signing defaults from the current tree (S-01)

Scope: `scripts/build_apks.sh`, `.env.signing.example`, `scripts/keystore/soko.keystore`, `.gitignore`, signing configuration.

1. Remove tracked private key material and encoded examples; replace examples with placeholders and ignore local key files. Never print secret values in logs or diffs shown to external tools.
2. Make release signing fail closed without explicitly supplied keystore, alias, and credentials; remove repository/default-password fallbacks. Keep debug signing clearly separate.
3. Test missing/partial inputs and a disposable fixture key; confirm no real signing credentials appear in output and no release silently uses debug signing.

Done when: current-tree secret scanning and fail-closed build checks pass. This does not remediate historical exposure or restore trust in the old key.

### 03 — Prepare and execute signing identity recovery (S-01)

Depends on: 01–02 and distribution evidence.

1. Produce a concrete migration procedure for the actual distribution channel, protected key storage, release access, backups, and certificate fingerprint verification.
2. Inventory historical exposure and prepare a reviewed history-cleanup procedure covering branches/tags, collaborator coordination, and cached copies. Treat the old key as compromised regardless of cleanup.
3. With required authorization and owner access, perform supported key migration and history cleanup, then verify installation/update continuity and artifact signer identity. Never overwrite an existing private key implicitly.

Done when: recovery actions and migration evidence are recorded. If owner/store access or approval is missing, leave this step blocked; repository cleanup alone cannot close S-01.

This step is split into one-run substeps in [SIGNING_RECOVERY.md](SIGNING_RECOVERY.md): 03a evidence/procedure (complete), 03b protected replacement identity, 03c installation migration, 03d coordinated history cleanup, and 03e evidence review. Continue 03b with backup/recovery and CI migration; never execute multiple substeps in one run.

### 04 — Define the transport and capability threat model (S-02/S-04/S-06/B-03)

1. Inventory REST routes, WebSocket packets, CLI whitelist entries, agent dispatch, file access, discovery, and transcript endpoints; record authentication and host impact.
2. Define loopback versus LAN exposure, browser/native trust enrollment, certificate changes, query-token replacement, per-device scopes, revocation, and destructive-action confirmation.
3. Specify finite request/message/connection/upload limits and test cases for hostile Wi-Fi, DNS rebinding, compromised phones, malicious files, and same-user local processes. Choose explicit Host/Origin handling for native clients, `null`, `file://`, and missing headers.

Done when: a route/capability matrix and implementable protocol migration contract exist. Browser WebSockets cannot set arbitrary Authorization headers; select a bounded authenticated handshake design without putting reusable tokens in URLs.

### 05 — Implement verified certificate enrollment and lifecycle (S-06)

Scope: `packages/security/src/tlsEngine.js`, fingerprint helpers, pairing flows, desktop certificate handling, mobile network clients.

1. Verify certificate generation, private-key permissions, SANs, persistence, expiry, and renewal behavior.
2. Implement authenticated fingerprint enrollment and pin validation across actual clients; replace blanket localhost certificate acceptance with bridge-specific verification.
3. Test valid pin, wrong pin, unexpected renewal, expired certificate, and a spoofed localhost service. Require visible re-enrollment when trust changes.

Done when: all supported client types reject an untrusted bridge and can enroll the legitimate bridge. Transport rollout must wait for compatible clients.

This step is split into one-run substeps: **05a** harden and verify bridge certificate generation, loading, permissions, SANs, persistence and expiry behavior; **05b** enroll and verify the bridge identity in Electron; **05c** revalidate Flutter native bridge networking and its applicability to shipped clients; **05d** implement authenticated enrollment and pin validation in the generated Android Java/WebView APK client; **05e** resolve browser companion trust/enrollment and run cross-client spoof, renewal and re-enrollment tests. Complete only one substep per run. No Step 06 transport enforcement until all supported clients pass 05e.

Step 05d is further split because the generated APK has distinct QR enrollment, WebView and native HTTPS clients: **05d1** add the bridge fingerprint to the desktop QR, enroll the pin through an explicit native confirmation tied to the scanned host, and prevent response-driven pin replacement; **05d2** enforce the pin and hostname on WebView/WSS and native notification/download requests, without a generic SSL-error bypass; **05d3** compile the generated variants and run spoof, renewal and installed-client checks. Complete one 05d substep per run; leave 05d open until 05d3 passes. Android's WebView API documentation advises cancelling SSL errors, so 05d2 must select a trust path that does not call `SslErrorHandler.proceed()` for arbitrary recoverable errors.

Step 05d2 is split into **05d2a** make the native notification sender require enrolled HTTPS, certificate validation, hostname verification and no redirect; **05d2b** implement a supported pinned WebView/WSS transport and pinned native download path without relying on `SslErrorHandler.proceed()`; **05d2c** exercise those paths with adversarial certificate/hostname/expiry tests. Complete one substep per run. Do not mark 05d2 complete before 05d2c evidence.

### 06 — Enforce secure LAN transport and credential migration (S-02)

Depends on: 04–05.

1. Require TLS for remote control/transfer; reject plaintext before routing. Default to loopback until LAN pairing is enabled; make any local development exception explicit.
2. Remove query bearer credentials, migrate HTTP/WebSocket clients using Step 04's contract, update discovery/QR advertisements, and invalidate old transport-era credentials with a clear re-pair flow.
3. Test remote HTTP/WS rejection, valid HTTPS/WSS, query-only rejection, IPv4/IPv6 loopback policy, mixed client versions, and absence of tokens in URLs/logs.

Done when: no supported LAN path silently downgrades and legitimate clients complete pairing/control/transfer securely.

### 07 — Replace WebSocket framing and enforce upgrade policy (S-05/B-02/B-03)

Scope: `createWebSocketServer()`, `corsHardener`, package manifests/lockfiles, protocol integration tests.

1. Select a maintained WebSocket implementation after checking current maintenance/security information; enforce Step 04's Host/Origin and authentication policy before privileged traffic.
2. Configure bounded payloads, connection counts, ping/pong, idle timeouts, and cleanup while preserving application packet semantics.
3. Exercise split/coalesced TCP reads, fragmented messages, invalid masking/opcodes, control frames, oversized payloads, malformed upgrades, and disconnects. Add bounded adversarial/fuzz cases.

Done when: valid fragmented traffic succeeds and malformed/oversized traffic is rejected without leaks or process failure.

### 08 — Isolate replay protection and reconnect state (unnumbered reliability issue)

1. Replace process-wide replay state with authenticated device/session state consistent with the protocol; inspect existing crypto replay guards before duplicating them.
2. Define reconnect/refresh/epoch handling so reconnecting cannot reset replay protection and device counters do not interfere.
3. Test two simultaneous devices, duplicates, out-of-order packets, clock rollback, reconnect, token rotation, and revocation.

Done when: independent devices work and replayed privileged packets fail across the specified session lifecycle.

### 09 — Bound upload resource consumption (S-03)

Scope: `/api/upload` and transfer stream tests.

1. Enforce valid Content-Length, streaming byte ceilings, per-device quota reservations, bounded concurrent admission, and request/idle timeouts.
2. Respect stream backpressure with coordinated abort/error handling; release reservations on every terminal path. Initially reject overlapping transfers if needed to protect the existing shared state.
3. Test exact/over limits, absent/lying length, slow streams, simultaneous admission, disconnect, write errors, and quota exhaustion using small fixtures.

Done when: memory/disk consumption is bounded and failures clean partial data and reservations without cancelling an unrelated transfer.

### 10 — Isolate transfers and finalize files safely (S-03/B-01)

Depends on: 09.

1. Associate state, progress, cancellation, and retry with authenticated device and transfer IDs; migrate clients. Represent unknown totals honestly rather than fabricating 1 MB.
2. Use unique temporary files and explicit collision/overwrite policy with race-safe finalization. Prevent path escape and unsafe symlink handling; received files must not become executable or auto-open.
3. Test concurrent devices, wrong-device cancellation, duplicate names, checksum mismatch, disk-full, shutdown, restart cleanup, and Windows/POSIX collision behavior.

Done when: no transfer overwrites another's state/data and successful/error progress reflects actual bytes. Record unavailable platform checks.

### 11 — Enforce remote feature scopes and confirmations (S-04)

Scope: bridge dispatch, CLI whitelist, `packages/agent-remote`, trust store, desktop controls.

1. Apply the route/capability matrix; disable remote CLI and agent dispatch until explicitly enabled and display persistent enabled state.
2. Constrain arguments/workspaces and remove unsafe whitelist operations. Bind destructive confirmations to the exact device/action with expiry and one-use enforcement.
3. Test denied/default access, valid scopes, argument injection/path escape, forged/replayed confirmation, and immediate revocation of open sessions.

Done when: pairing alone does not grant all host capabilities and server-side checks protect every affected dispatch path.

### 12 — Harden remaining authorization and abuse controls (S-04 and other controls)

1. Enforce the matrix for sensitive read endpoints and remaining mutations, including transcripts, workspaces, file metadata, notifications, and discovery.
2. Add bounded REST bodies and per-device/network rate controls outside pairing; use appropriate constant-time credential checks and reconnect-resistant limits.
3. Verify POSIX permissions and Windows protection for trust-store secrets/backups. Test unauthenticated, expired, wrong-scope, revoked, malformed, and rate-limited requests.

Done when: route inventory has no unreviewed sensitive endpoint and revocation/rate limits survive reconnects as designed.

### 13 — Redact diagnostics and define retention

1. Remove active/entered PIN, token, session-key, and credential-bearing URL logging across bridge and clients.
2. Minimize workspace/task/path disclosure; define log rotation, retention, and diagnostic export redaction for logs/crash reports/update metadata.
3. Trigger failed pairing/auth/dispatch/upload paths using sentinel secrets and verify neither normal logs nor diagnostic exports contain them.

Done when: diagnostic evidence shows useful errors without sensitive pairing or task material.

### 14 — Harden desktop IPC, navigation, and CSP (S-08)

1. Restrict IPC by expected window/webContents and trusted sender frame; validate payload types, bounds, paths, and URL destinations.
2. Restrict navigation/new windows and external URL handling. Apply a restrictive packaged CSP; harden Tauri if shipped, otherwise explicitly remove it from supported release claims.
3. Test untrusted frames/windows, malformed IPC, disallowed URLs, injected content, and normal desktop flows; run the frontend build and packaged smoke check.

Done when: supported shells enforce the boundary and required UI operations remain functional.

### 15 — Make bridge ownership and startup explicit

1. Verify a loopback responder is the trusted Soko bridge before attaching; track spawned process ownership instead of killing arbitrary listeners.
2. Make autostart opt-in, preserve existing explicit preferences, and document unprivileged per-user service/firewall behavior.
3. Test occupied port by unrelated service, bridge crash/restart, shutdown ownership, first launch, existing settings, upgrade, and uninstall behavior.

Done when: desktop lifecycle does not trust/terminate unrelated services and first launch does not silently enable startup or LAN exposure.

### 16 — Make dependency installation reproducible (D-02)

1. Establish authoritative workspace/nested lockfile policy and supported Node/package-manager versions; reconcile actual dependency graphs.
2. Change CI/release installs to frozen installs, retain Flutter resolution and Cargo locks for shipped apps, and align CI/release runtimes.
3. Verify clean installs/builds leave lockfiles unchanged and deliberately stale lockfiles fail. Avoid unrelated dependency upgrades.

Done when: supported release dependency graphs are reproducible from tracked inputs.

### 17 — Enforce CI security and release permissions (S-07)

1. Pin reviewed actions to immutable commits and use least-privilege job permissions. Validate release inputs without unsafe shell interpolation.
2. Add applicable tests/type checks, dependency/security and secret scans, Android manifest permission review, and automated dependency-update configuration.
3. Prepare protected-tag/environment policy for authorized owners; test failing gates with fixtures and ensure untrusted PRs cannot access publishing secrets.

Done when: required checks actually gate release jobs, with external repository settings verified or explicitly blocked. Re-check current action/dependency guidance when implementing.

### 18 — Inventory shipped components and license obligations (S-09)

1. Generate per-target SPDX or CycloneDX SBOMs from packaged contents, including Electron/Flutter/Rust, FFmpeg, vendored jsQR, fonts, and assets.
2. Add third-party notices and an evidence-backed license policy; review unknown/copyleft/source-available components and branding/offline-music distribution rights with the appropriate owner.
3. Verify packaged notices/SBOM component versions and make unknown/disallowed licenses fail policy checks unless a documented review resolves them.

Done when: each target has auditable source/license evidence and required notices. Monetization is not a remediation implementation task; unresolved distribution rights remain a release blocker.

### 19 — Gate release asset completeness and provenance (S-07/D-01)

1. Use Step 01's support matrix to require advertised platforms; remove optional failure behavior for required platforms and omit unsupported assets explicitly.
2. Generate/verify artifact signatures, checksums, and signed provenance binding artifacts to the build/source; attach per-artifact SBOM/notices.
3. Validate a staged release manifest against actual filenames/assets before publication. Test missing platform, failed signing, wrong filename, and digest mismatch; do not publish during tests.

Done when: incomplete or unverifiable releases cannot reach publication, and advertised platforms exactly match staged assets.

### 20 — Verify updater metadata and downloaded assets

Scope: `scripts/publish_gist_update.js`, desktop updater/feed integration.

1. Generate URLs from verified release assets instead of unchecked name construction; establish authenticated metadata and signer trust for each updater path.
2. Verify integrity/authenticity before installation, enforce downgrade policy, and define atomic update/failure recovery. Checksums alone do not authenticate assets.
3. Test valid update, tampered metadata/asset, wrong signer/platform, missing asset, interrupted download/install, and rollback on supported targets.

Done when: updater accepts only authorized artifacts and failed updates preserve a usable installation.

### 21 — Document operational ownership and recovery

1. Add security reporting contact, supported OS/platform matrix, permissions/data-flow/privacy documentation, and accurate local-process trust limitations.
2. Document key/certificate/token rotation, lost-device revocation, trust-store/settings backup and recovery, log handling, update rollback, and incident response.
3. Assign owners/escalation paths and walk through recovery procedures using disposable data; leave unknown contacts/owners explicit rather than inventing them.

Done when: operators and users have validated recovery instructions and real ownership. No new billing/cloud/monetization implementation is included.

### 22 — Validate production candidates across supported platforms

Depends on: all applicable implementation steps and resolved release blockers.

1. Run clean supported-platform build/test matrix, focused security suites, installed-app smoke tests, previous-release upgrade, uninstall, transfer failure, and multi-device scenarios.
2. Perform the focused threat-model review and arrange independent security testing of pairing, TLS, WebSockets, authorization, execution, uploads, and updates.
3. Record exact candidate revision, artifact digests/signers, environments, results, residual risks, and release decision. New defects become separately numbered single-run steps; do not fix them opportunistically in this validation run.

Done when: all release criteria have evidence and independent-review findings are resolved or explicitly assessed by the release owner. Publishing is a separate authorized action.

## Coverage map

| Audit item | Steps |
| --- | --- |
| S-01 | 01–03 |
| S-02 | 04–06 |
| S-03, B-01 | 09–10 |
| S-04 | 04, 08, 11–13 |
| S-05, B-02 | 07 |
| S-06 | 04–06 |
| S-07 | 16–17, 19–20 |
| S-08 | 14 |
| S-09 | 18 |
| B-03 | 04, 07 |
| D-01 | 01, 19 |
| D-02 | 16 |
| Replay state; collisions; service ownership; updater mismatch | 08, 10, 15, 19–20 |
| Logging, route access, limits, network defaults, threat review | 04, 06–07, 09, 11–13, 22 |
| Recovery, startup, support, incident response, broad deployment | 15, 21–22 |

## Progress and handoff

Current state: **Steps 01–02, 04, 07 (loopback-only desktop scope), 08, 09, 10, 11 and 16 complete in the repository; Step 03a–03b complete; Step 03c installation migration pending; Steps 05a–05c, 05d1 and 05d2a complete; Step 15 startup preference substep complete; Steps 05d2b–05d2c and 05d3 deferred outside the current release scope; Step 05e and Steps 06, 12–14, remainder of 15, and 17–22 pending**.
The owner chose a temporary **desktop-only, loopback-only release scope** on 2026-12-12. Android APKs and all phone/browser LAN pairing are excluded until transport trust passes. Step 05d2b is no longer a prerequisite for a desktop-only candidate, but it remains required before Android is reintroduced. Step 16 was selected independently while that decision was pending. Step 03c is owner-deferred; Step 03d writable Git cleanup is complete but GitHub-managed PR ref cleanup remains an external support follow-up. Do not mark Step 03, 05d2, 05d or 05 complete.

### 2026-12-18 — Step 11 complete (enforce remote feature scopes and confirmations — S-04)

- Revalidated S-04: newly paired remote devices received unrestricted access to CLI/agent/unpair/revoke endpoints without per-device scopes; `CLI_WHITELIST` used shell strings including `'test'`/`'agy-test'` and lacked `hasOwnProperty` (allowing prototype keys like `'toString'`); `openFileOrFolder()` interpolated paths into `exec()`; `AGENT_SEND_PROMPT` trusted client-supplied `packet.encrypted === true`; `AgentSessionManager.dispatchPrompt()` unconditionally passed `--dangerously-skip-permissions` and lacked workspace allowlist or symlink containment checks; WS trust mutations (`PAIR_DECISION`, `REGENERATE_PIN`, `UNPAIR_REQUEST`, `REVOKE_ALL_SESSIONS`) and HTTP pairing endpoints lacked owner-only/self-only checks and confirmation; unpair/revoke left WS sockets open; `broadcastPacket()` leaked CLI/agent output to minimal-scope sockets.
- Changes:
  - `scripts/capability_policy.js`: defined `ENFORCED_REMOTE_CAPABILITIES` (`device.read`, `telemetry.read`, `agent.read`, `agent.prompt`, `cli.read`), `RESERVED_REMOTE_CAPABILITIES` (rejected until Step 12 enforces them so operators see no false least-privilege guarantee), `DEFAULT_DEVICE_SCOPES` (`['device.read', 'telemetry.read']`), atomic `0o600` fail-closed `remote_features.json` (both toggles default OFF, empty `approvedWorkspaces`), `realpathSync` + OS case-folding `isPathWithinApprovedWorkspaces`, defense-in-depth `isDestructivePrompt` heuristic, and one-use/expiring/principal+action+target-bound `createConfirmationManager`.
  - `packages/security/src/trustStore.js`: normalized `scopes` defaulting to `['device.read', 'telemetry.read']`; added `getScopes`, `hasScope`, and `setScopes` synchronized across aliases sharing `sessionKey`.
  - `scripts/middleware/stages/rbacStage.js`: removed `'test'` and `'agy-test'` from `DEFAULT_CLI_WHITELIST`.
  - `packages/agent-remote/src/agentSessionManager.js`: removed `--dangerously-skip-permissions`; enforced intermediate-segment symlink rejection & `realpathSync` containment in `resolveSessionPaths()` (returning `realTranscript`); restricted workspace extraction to trusted header line `i === 0`; validated prompt string/null-bytes/16000-char limit and fail-closed `approvedWorkspaces` BEFORE queueing; dropped stale `discoveredFiles` fallback; passed validated `cwd` to `spawn('agy', ...)`.
  - `scripts/soko_bridge.js`: converted `CLI_WHITELIST` to pure-JS handlers + `execFile(..., { shell: false })` tuples without `'test'`/`'agy-test'`; fixed `executeWhitelistedCli` with `Object.prototype.hasOwnProperty.call`; switched `openFileOrFolder` to `execFile(..., { shell: false })`; replaced spoofable `packet.encrypted` with local `isEncryptedEnvelope`; added safe `ENCRYPTED_PACKET` unwrapping; added owner-only `/api/security/remote-features` (public summary only on `/api/status`/`BRIDGE_STATUS`), `/api/devices/scopes`, `/api/security/confirmations`, and owner-only guards on pairing/unpair/revoke/open/simulate/HUD endpoints; gated HTTP & legacy WS CLI/agent/token routes and `broadcastPacket()` (including `com.soko.cli` `NOTIFICATION_POST`) by scope & feature toggle; closed sockets immediately on unpair/revoke (`4001`) and scope removal (`4003`) with stream subscriber cleanup; added byte-counted `readJsonBody` (`413`/`400`, `Connection: close` on `413`).
  - `apps/desktop/src/services/connection.ts`: updated `revokeAllSessions()` to request owner confirmation before revoking and avoid falling through to WS on non-2xx HTTP errors; added `getRemoteFeatures()`/`setRemoteFeatures()`.
  - `tests/test_feature_scopes.js` (18/18, wired into `npm run test:security`), updated `tests/test_security.js` and `tests/test_replay_isolation.js`.
- Independent review blockers resolved before commit: gated legacy HTTP/WS agent/CLI/telemetry endpoints and HUD mutations (`B1`), scoped `broadcastPacket()` to block passive leakage (`B2`), rejected unassigned Step 12 reserved scopes (`B3`), restricted transcript workspace extraction to line 0 + removed stale fallback + passed `cwd` to `spawn('agy', ...)` (`B4`), fixed `ConnectionManager.revokeAllSessions()` HTTP error fallthrough (`B5`), tightened `ENCRYPTED_PACKET` unwrapping to preserve sibling fields (`B6`), gated unauthenticated HTTP pairing PIN/approval endpoints as owner-only (`B7`), and tightened `isDestructivePrompt` regexes (`B8`). Also added `readJsonBody` (`413`/`400`), `Object.create(null)`, strict boolean checks, `hasOwnProperty` arg checks, and stream subscriber cleanup on revoke.
- Validation (Node `v24.24.0`, Linux x64, disposable ports/temp dirs, stub `agy`): `test_feature_scopes.js` (18/18), `PORT=8799 npm test`, `npm run test:security`, `npm run test:island` (15/15), `npm run build:desktop`, `node tests/test_pr_metadata.js`, and `git diff --check`.
- Remaining risks / deferred scope: `files.*`, `audio.*`, `notify.write`, and `auth.refresh` enforcement remain for **Step 12** (currently rejected by `validateRequestedScopes` until enforced). `isDestructivePrompt` is strictly a heuristic defense-in-depth layer on top of removing `--dangerously-skip-permissions`. Windows/macOS `execFile` paths, live packaged Electron, and real `agy` CLI sessions were not exercised in this headless Linux environment.
- Next eligible step: **Step 12** (harden remaining authorization and abuse controls).

### 2026-12-18 — Step 10 complete (isolate transfers and finalize files safely — S-03/B-01)

- Revalidated S-03/B-01: real uploads shared one mutable `activeTransferSession`, wrote predictable `*.part` files with `0o644` flags `'w'` (symlink-follow/truncate risk), and published via `fs.renameSync` (silent overwrite on POSIX); WS `FILE_CANCEL`/`FILE_RETRY` bypassed `PRIVILEGED_PACKETS`; REST/WS cancellation lacked device ownership; `/api/transfers` and downloads lacked `lstatSync`/`realpathSync`/`O_NOFOLLOW` symlink defense; desktop/mobile clients retained fabricated `52000000`/`42000000`/`35000000` fallbacks and ignored collision-renamed server filenames.
- Changes:
  - `scripts/upload_policy.js`: added `ensureSafeTransfersDir` (rejects symlinked `TRANSFERS_DIR`, returns `realpathSync`), `openUniqueTempFile` (`.soko-tmp-<transferId>.part`, `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, `0o600`), `buildCollisionCandidateName` (regex-safe `stem-1.ext` avoiding sanitizer 404, extensionless support, `NAME_MAX` stem truncation, safe string-attempt check), `finalizeUploadedFileSafe` (`0o644` pre-publish chmod, atomic `fs.linkSync` + `unlinkSync` with `O_EXCL | O_NOFOLLOW` copy fallback for `EXDEV`/`EPERM`/`ENOSYS`/`ENOTSUP`/`EINVAL`), and `cleanupOrphanedUploadTemps` (regular `.soko-tmp-*.part` files only).
  - `scripts/soko_bridge.js`: replaced shared real-upload state with `activeUploads = new Map()` keyed by server-generated `transferId` and verified owner (`resolveHttpAuthorizedOwner` / `resolveWsAuthorizedOwner`), enabling concurrent uploads across distinct devices up to Step 09 caps while keeping simulated transfers mutually exclusive (`409 TRANSFER_BUSY`); enforced device-owned cancellation (`403 FORBIDDEN_TRANSFER_OWNER`, `404 TRANSFER_NOT_FOUND`, `409 TRANSFER_ID_REQUIRED` for ambiguous loopback cancel); added `FILE_CANCEL`/`FILE_RETRY` to `PRIVILEGED_PACKETS`; hardened `sanitizeAndResolveUploadPath` (trailing dots/spaces, literal `*.part`, macOS/Windows case-folding), `resolveSafeExistingTransferPath`, `GET /api/transfers`, `POST /api/transfers/open` (folder and file), and download `O_RDONLY | O_NOFOLLOW` + `fstatSync` + fd-backed `createReadStream`; sanitized `startSimulatedTransfer` filenames with owner tracking; handled malformed percent-encoding (`400`); added startup orphan cleanup and `SIGTERM`/`SIGINT`/`exit` temp cleanup. Also removed a misplaced dead `options.isExpectContinue` snippet inside `isRequestAuthorized(req)` left over from Step 09.
  - `apps/desktop/src/services/connection.ts` & `apps/mobile/companion/index.html`: removed fabricated `52000000`/`42000000`/`35000000` telemetry fallbacks, sent `transferId`/`id` on cancel requests, and parsed server-returned `filename`/`id` on `/api/upload` completion.
  - `tests/test_transfer_isolation.js` (wired into `npm run test:security`), updated vacuous `.part` checks in `tests/test_integration.js` and `tests/test_upload_limits.js`: verified collision naming & `'00000000'` hex suffix, `EXDEV` fallback, startup orphan cleanup, concurrent same-filename uploads with non-executable `0o644` final mode & `0o600` in-flight mode, wrong-device `403` / WS `SECURITY_ALERT` / unauth `FILE_CANCEL` / ambiguous loopback `409`, planted/dangling symlinks, symlinked `TRANSFERS_DIR` across upload/list/open, `.part`/trailing-dot/DOS-reserved filenames, malformed URLs, and `SIGTERM` shutdown cleanup.
- Independent review blockers resolved before commit: enforced `ensureSafeTransfersDir` on `GET /api/transfers` and `POST /api/transfers/open` (folder), eliminated download TOCTOU symlink/ENOENT race with `O_RDONLY | O_NOFOLLOW` + `fstatSync` + fd streaming, and fixed cross-device simulated-transfer owner attribution/restart guard on `/api/transfer` and `/api/transfer/retry`. Also fixed `buildCollisionCandidateName('00000000')` coercion and `finalizeUploadedFileSafe` fallback exclusive open.
- Validation (Node `v24.24.0`, Linux x64, disposable ports/temp dirs): `test_transfer_isolation.js` (8/8), `PORT=8799 npm test`, `npm run test:security`, `npm run test:island`, `npm run build:desktop`, `node tests/test_pr_metadata.js`, and `git diff --check`.
- Remaining risks / deferred scope: Windows NTFS/FAT32/exFAT and macOS APFS case-insensitive collision paths, real `ENOSPC` disk-full, and browser/Electron UI testing of `connection.ts`/`index.html` were not exercised in this Linux headless environment.
- Next eligible step: **Step 11** (enforce remote feature scopes and confirmations — S-04).

### 2026-12-18 — Step 09 complete (bound upload resource consumption — S-03)

- Revalidated S-03 against `scripts/soko_bridge.js`: `/api/upload` accepted absent/lying/chunked `Content-Length` (fabricating `1000000` bytes and `42000000` B/s), had no byte ceiling, daily quota, concurrency cap, idle timeout, backpressure pause/drain, or `writeStream.on('error')` handler; unconditionally cancelled active unrelated transfers; compared SHA-256 with `!==`; double-broadcasted `FILE_CANCEL` after `FILE_FAILED`; and lacked `checkContinue` gating for `Expect: 100-continue`.
- Changes:
  - `scripts/upload_policy.js`: pure policy/admission module implementing downward-only clamped env overrides (hard caps: `512 MiB`/transfer, `2 GiB`/device/UTC day, `1`/device, `4`/global, `30s` idle timeout, `1024` quota entries), strict `rawHeaders` `Content-Length` & `Transfer-Encoding` validation, strict non-blank 64-hex SHA-256 validation, `crypto.timingSafeEqual` digest comparison, and atomic synchronous concurrency/daily-quota reservations safe across UTC midnight rollover and active 0-byte uploads.
  - `scripts/soko_bridge.js`: recorded `req._authDeviceId` in `isRequestAuthorized(req)` and reused computed `isAuthorized`; gated `/api/upload` with `Expect: 100-continue` (`checkContinue` + `headersTimeout = 30s`) while restoring `100 Continue` for non-upload routes; enforced streaming byte ceilings, `req.pause()`/`drain` backpressure (guarding single `drain` listener), idle timeout, `writeStream.on('error')` with persistent silent sink in `detachListeners()` (preventing deferred `EACCES` crash observed on Node 24), `writeStream.end((err) => ...)` error check, Node 24 `req.on('close')` guarded by `!req.complete`, idempotent `settle()`, single terminal `FILE_FAILED`/`FILE_CANCEL` event, honest `totalBytes` and computed speed, `409 Conflict` overlap protection (symmetrical on `/api/transfer` and `/api/transfer/retry`), and clean `startSimulatedTransfer` completion reset + `onCancel` hook. Fixed `rejectUnauthorized(res, req)` on `/api/upload`.
  - `tests/test_integration.js`: cancelled Suite 4c's simulated transfer before Suite 5a real uploads.
  - `tests/test_upload_limits.js` (wired into `npm run test:security`): verified downward-only env clamping, length/smuggling/duplicate/SHA-256 validation, 1/device & 4/global & UTC rollover, exact/0-byte/over-limit HTTP uploads, checksum mismatch emitting only `FILE_FAILED`, `Expect: 100-continue` rejection and non-upload `100 Continue`, half-closed under-run, idle timeout `408`, external cancel `499`, overlap `409`/`429` preserving active upload, daily quota exhaustion, and read-only directory write-error survival.
- Independent review blocker resolved before commit: restored `res.writeContinue()` for non-`/api/upload` routes when `checkContinue` listeners are active; also tightened blank SHA-256 rejection, protected active/same-day quota entries in `pruneStale`, cleared `sendUploadError` timers cleanly, avoided duplicate `isRequestAuthorized(req)`, and guarded single `drain` listener registration.
- Validation (Node `v24.24.0`, Linux x64, disposable ports/temp dirs): `test_upload_limits.js` (9/9), `PORT=8799 npm test`, `npm run test:security`, `npm run test:island`, `node tests/test_pr_metadata.js`, and `git diff --check`.
- Remaining risks / deferred scope: unique temp filenames, per-transfer IDs, collision/overwrite policy, symlink-safe finalization, and device-owned cancellation remain for **Step 10**. Remote `deviceA` vs `deviceB` quota isolation, backpressure under slow disk, and `ENOSPC` were unit-tested or statically reviewed rather than exercised on a real constrained filesystem.
- Next eligible step: **Step 10** (isolate transfers and finalize files safely — S-03/B-01).

### 2026-12-18 — Step 08 complete (isolate replay protection and reconnect state)

- Revalidated replay flaws: process-wide `highestSeenPacketId` mixed all devices/trust planes and accepted `NaN`/`Infinity`/floats; `ENCRYPTED_PACKET` fell back to untrusted `packet.deviceId` and global `pairedDevice.id`, lacked a fail-closed `return`, and used a per-socket `EnvelopeCipher` (resetting replay protection on reconnect); `EnvelopeCipher.decrypt()` and `sokoCrypto.js` recorded `packetId` before AES-GCM authentication succeeded (pre-GCM poisoning); `PAIR_DECISION` and `/api/devices/pair-select` matched unrelated sockets by IP, self-claimed `deviceId`, or sole-client fallback; token reconnect and `TOKEN_REFRESH` dropped `socket.token`/`socket.deviceId`.
- Changes:
  - `packages/security/src/crypto/replayGuard.js`: enforced safe non-negative integer `packetId` and finite positive `timestamp`, split read-only `check()` from mutating `record()` (preserving `checkAndRecord()`), fixed sliding-window pruning boundary (`id <= highest - windowCapacity`), and added bounded `maxEntries` LRU eviction and optional `entryTtlMs`.
  - `packages/security/src/crypto/envelopeCipher.js`: switched `decrypt()` to read-only `check()` before AES-256-GCM decryption and `record()` only after tag verification succeeds.
  - `packages/security/src/trustStore.js`: added `replayEpoch` (default `1`) in `_normalizeRecord`.
  - `apps/mobile/companion/crypto/sokoCrypto.js`: tracked `activeSessionKeyHex` so same-key reconnect/reload preserves replay state while a new key resets sequence/window; moved `seenPacketIds.add()` after `subtle.decrypt()` with strict `packetId`/`timestamp` validation and a 1024-entry bound.
  - `scripts/soko_bridge.js`: removed global `highestSeenPacketId`; added three isolated `ReplayGuard` instances (`encryptedReplayGuard`, `authenticatedPlainReplayGuard`, `ephemeralReplayGuard`) keyed by SHA-256 session-key scope + `replayEpoch` (so alias IDs and bearer-only token refreshes cannot reset encrypted replay protection, while re-pairing bumps epoch and unpair/revoke-all clear state and delete alias records); removed `packet.deviceId`/`pairedDevice.id` fallback in `ENCRYPTED_PACKET` with fail-closed `return`; used a local `replayChecked` variable (never trusting client JSON `_replayChecked`) and required `packetId`/`timestamp` on all non-exempt plaintext packets; fixed missing `socket.token`/`socket.deviceId` bindings and `.expired` checks; restricted `PAIR_DECISION` and `/api/devices/pair-select` matching strictly to `pending.socket` or already-authorized same-`deviceId` sockets (removing unverified `deviceId`, IP, and sole-client hijack fallbacks); used `nextSessionKey` in `PAIR_CONFIRM`.
  - `packages/security/tests/crypto_unit.test.js` and `tests/test_replay_isolation.js` (wired into `npm run test:security`): verified safe-int checks, read-only `check()`, pruning/LRU/TTL bounds, post-GCM recording, two simultaneous devices, cross-device `ENCRYPTED_PACKET` rejection, anonymous `MAX_SAFE_INTEGER` DoS defense, out-of-order window, clock rollback/drift, reconnect replay rejection, plaintext token replay rejection before auto-auth, bearer refresh preserving encrypted window, re-pair epoch bump, unpair isolation, revoke-all, spoofed `_replayChecked: true`, missing `packetId`/`timestamp`, `COMPANION_ANNOUNCE` `deviceId` spoofing defense, and `sokoCrypto.js` Web Crypto behavior.
- Independent review blockers resolved before commit: eliminated spoofable `packet._replayChecked`, required `packetId`/`timestamp` on non-exempt plaintext packets, removed unverified `deviceId`/sole-client hijack fallbacks in `PAIR_DECISION`/`pair-select`, made `sokoCrypto.js` reset replay state only on key change, moved `seenPacketIds.add()` post-GCM, made `findValidTrustedDevice` fail closed on `!validation.valid`, and added alias deletion on unpair.
- Validation (Node `v24.24.0`, Linux x64, disposable ports/temp config): `crypto_unit.test.js` (19/19), `test_replay_isolation.js` (11/11), `test_crypto_e2ee.js` (15/15), `PORT=8799 npm test`, `npm run test:security`, `npm run test:island`, `node tests/test_pr_metadata.js`, and `git diff --check`.
- Remaining risks / deferred scope: mobile companion `sokoCrypto.js` still resets in-memory `activeReplaySequence` to `0` across full page reload/WebView restart while persisting `sessionKey` (must persist sequence or negotiate reconnect epoch before reopening LAN pairing). `UNPAIR_REQUEST` still de-authorizes all remote sockets and constant-time token equality remains for Step 11/12. Desktop loopback plaintext packets remain exempt from same-ms duplicate collision due to bare `Date.now()` senders.
- Next eligible step: **Step 09** (bound upload resource consumption — S-03).

### 2026-12-18 — Step 07 complete (loopback-only desktop scope)

- Revalidated findings S-05/B-02/B-03 against `scripts/soko_bridge.js`, `packages/security/src/corsHardener.js`, and `packages/security/src/tlsEngine.js`: raw WebSocket upgrade skipped Host/Origin validation and RFC 6455 version checks; manual parser rejected valid fragmented messages and ignored Ping frames; `tlsEngine.multiplexSocket` had no first-byte timeout; `CorsHardener` allowed missing/portless Hosts and `null`/`file://` Origins.
- Dependency research: pinned `ws@8.23.4` (zero required transitive dependencies; patched for CVE-2026-140009 >=8.23.0, CVE-2026-48779 >=8.21.0, CVE-2026-45736 >=8.20.1).
- Changes:
  - `packages/security/src/corsHardener.js`: added `isStrictHostAllowed`, `isStrictOriginAllowed`, and `validateUpgradeRequest` (scans `rawHeaders` to reject duplicate `Host`/`Origin`, enforces exact bound port, rejects mixed schemes and non-canonical origins, preserves legacy methods for existing unit tests). Normalized IPv6 entries in `options.allowedHosts`.
  - `packages/security/src/tlsEngine.js`: added 5s `firstByteTimeoutMs` and early error/destroyed-socket cleanup in `multiplexSocket`.
  - `scripts/soko_bridge.js`: replaced custom framing parser with one shared `WebSocketServer({ noServer: true, maxPayload: 256 * 1024, perMessageDeflate: false, skipUTF8Validation: false, maxPendingAutoPongs: 16, clientTracking: false })` across HTTP and HTTPS; enforced RFC 6455 version 13, strict Host/Origin validation, 16-client global / 8 pending / 4 per-non-loopback-IP caps (keyed on real `remoteAddress`, never `x-simulate-remote-ip`), 5s handshake timeout, 30s/60s ping/pong idle timeout, binary frame rejection (`1003`), bufferedAmount backpressure eviction (`1 MiB`), idempotent `cleanupWsClient`, `ws.encrypted` propagation, graceful `finish`-awaited HTTP upgrade rejections, and `PORT=0` actual-port resolution. Fixed `isSocketOpen` checks in `activeStreamSubscribers` and pending-pair socket lookup.
  - `tests/test_ws_security.js` (wired into `npm run test:security`), `packages/security/tests/security_unit.test.js`: added real-socket adversarial coverage for Host/Origin/duplicate headers, version 13, split/coalesced reads, fragmented text, exact/over 256 KiB payload bounds, unmasked/opcode/RSV/control/binary/invalid-UTF-8 rejection, fuzz closure, direct CVE-2026-140009 `maxPendingAutoPongs=16` enforcement, 16-client mixed HTTP+HTTPS cap, first-byte timeout, opt-out `file://`/`null` rejection on `wss://`, and `PORT=0` ephemeral binding.
  - Fixed portless `Host: 127.0.0.1` in `tests/test_agent_remote_integration.js` and coalesced upgrade `head` parsing in `tests/test_device_scanning_live.js` and `tests/test_integration.js` (eliminating a flaky `BRIDGE_STATUS` timeout).
- Independent review blockers resolved before commit: copied `ws.encrypted` for `AGENT_SEND_PROMPT` over `wss://`, waited for `'finish'` before destroying rejected upgrade sockets, and replaced weak fuzz/ping-flood assertions with strict assertions.
- Validation (Node `v24.24.0`, Linux x64, disposable ports/temp config): `security_unit.test.js` (23/23), `test_ws_security.js` (16/16), `PORT=8799 npm test`, `npm run test:security`, `npm run test:island`, `node tests/test_pr_metadata.js`, `npm run build:desktop`, `npm audit --omit=dev --audit-level=high`, and `git diff --check`.
- Remaining risks / deferred scope: packaged Electron still loads via `file://`, so `Origin: file://`/`null` remains temporarily permitted on loopback `wss://` (`SOKO_ALLOW_ELECTRON_FILE_ORIGIN=0` disables it) until Step 14 replaces `loadFile`. `x-simulate-remote-ip` remains only for test `isLocalDesktop` downgrade (cannot bypass Host/Origin or connection limits) until Step 11/12. LAN `allowedHosts`/`allowedOrigins` wait for Step 05e/06. Live packaged Electron binary, Windows/macOS, and LAN mode were not tested here.
- Next eligible step: **Step 08** (isolate replay protection and reconnect state).

### 2026-12-13 — Step 17 PR policy gates, candidate

- Added a read-only `pull_request` workflow for stable PR title and branch checks plus workflow lint. The metadata validator accepts conventional titles and typed branch names, with a branch-name exception only for the actual Dependabot account. GitHub event strings enter through environment variables, not shell interpolation. The workflow uses no publishing secrets.
- `actionlint` is pinned to official release 1.7.12 with the published Linux archive SHA-256 checked before execution. It lints all workflow files on every PR so the check can be required without path-filter skips. External ShellCheck integration is disabled until its version and baseline findings are reviewed.
- Local validation: `node tests/test_pr_metadata.js` passed, current workflows passed `actionlint -shellcheck=`, and a disposable malformed YAML fixture failed as expected. PR #13 passed `PR metadata`, `Workflow lint`, and the existing CI check on commit `bf2bd44a09abc0f3cf930c8fee14358ab9acd06a`. The `master` protection rule now requires all three checks from GitHub Actions, requires an up-to-date branch, and enforces checks for admins. PR #12 is blocked until it receives the new policy checks; merge PR #13 first, then refresh PR #12. This does not close Step 17 or authorize a release.

### 2026-12-12 — Temporary Android LAN release exclusion

- Release workflow builds/uploads only Linux and Windows desktop artifacts; Android signing secrets are not passed to release jobs, and publication rejects an APK if one appears among staged assets. The future Gist payload and desktop updater omit Android download links; the desktop update UI no longer offers an APK.
- The bridge binds only `127.0.0.1`, stops advertising LAN IPs and does not start mDNS. This also suspends browser companion LAN access, which lacks a completed browser trust path. The APK generator remains for local development, and older releases may still contain APKs; those historical assets were not altered.
- This is a release-scope reduction, not completion of Android certificate pinning. A return to Android LAN requires Steps 05d2b–05d3 and installed-client tests, followed by the applicable transport, authorization, transfer, and release gates. No release was created.
- Validation: desktop TypeScript/Vite build passed; display/updater tests passed 26/26; the isolated bridge security suite passed 85/85 including a non-loopback connection rejection; bridge-health TLS spoof tests passed. Workflow YAML and release-scope checks passed. A packaged Linux/Windows artifact and staged release were not built in this run.
- [CI run 49002440256](https://github.com/Saurabh-singhx/soko/actions/runs/49002440256) passed on commit `f8d46f9`, including the full integration suite, security suite, audit gate and desktop frontend build.

### 2026-12-12 — Step 16 dependency install gate complete

- Node 24 is the common CI, release and local runtime (`.node-version`). The root npm workspace `package-lock.json` is authoritative for the Electron app and generated Android web bundle. The redundant desktop lock was removed. Generated Java Android builds are handled by `scripts/build_apks.sh`; Tauri and Flutter are not current shipped targets, so their lockfile policy awaits a platform scope decision.
- CI and all release jobs now use `npm ci`; release jobs install before applying the build version. `scripts/update_version.js` updates the root lock metadata with package versions. The root and desktop lock entries were reconciled from 1.0.4 to current 1.0.5. No dependency versions were upgraded.
- Local `npm ci --dry-run --ignore-scripts --offline --no-audit --no-fund` and `npm run build:desktop` passed; the build only changed the intended lock metadata in the working tree. [CI run 49000773186](https://github.com/Saurabh-singhx/soko/actions/runs/49000773186) passed on commit `a9cd2ea`, including clean `npm ci`, tests and the frontend build. A separate temporary-directory clean install could not finish offline because `yocto-queue` was not in the local npm cache. With registry access, a disposable stale-lock fixture failed as expected with npm `EUSAGE` and `Missing: left-pad@1.3.0 from lock file`.

### 2026-12-12 — Step 17a workflow pinning and privilege reduction in progress

- Current action tag targets were resolved through the GitHub API and pinned to full commit SHAs in CI, release and Android signing validation. CI explicitly requests read-only repository contents. Release jobs default to read-only contents; only the publish job requests write access.
- The manually supplied release version now enters through an environment variable and is validated before being written to job outputs. Dependabot is configured for weekly npm and GitHub Actions updates.
- Release publication was not exercised. Step 17 still needs applicable scans, failure fixtures, and external repository protection checks; Steps 19–20 remain prerequisites to a production release.
- A production dependency audit gate was added to CI after `npm audit --omit=dev --audit-level=high` reported zero findings on 2026-12-12. The full dependency audit reports 19 findings (1 critical, 4 high), including Electron and build tools; these require reviewed upgrades and a build validation before a full audit gate can pass. Secret scanning and Android permission review remain pending.

### 2026-12-12 — Step 15 startup preference substep complete

- Packaged Electron now registers for system startup only when a saved boolean preference exists. A first launch leaves startup unregistered; existing true/false choices are reapplied. An existing OS startup entry with no saved preference is left as found pending an explicit user choice.
- `node tests/test_autostart.js` and `npm run build:desktop` passed. Bridge ownership and occupied-port behavior remain pending, so Step 15 is not complete.
- Desktop bridge health now uses HTTPS and verifies the peer certificate against the local enrolled bridge identity before accepting an existing listener. An isolated test with disposable certificates and ephemeral loopback ports passed for the valid bridge, wrong certificate, plaintext spoof and unhealthy status. Process ownership, startup race handling and frontend HTTP traffic remain pending; the health check alone does not close Step 15 or Step 06.
- [CI run 49001553256](https://github.com/Saurabh-singhx/soko/actions/runs/49001553256) passed on commit `6050ec3`, including the bridge-health security test and production dependency audit gate.

### 2026-12-12 — Step 05d2a complete

- Revalidated: the generated notification listener sent plaintext HTTP if no pin was stored, upgraded arbitrary stored addresses to HTTPS only when a pin existed, compared a fingerprint in a custom trust manager without checking validity or self-signature, and installed a hostname verifier that always returned true. This path carried an access token and notification content.
- Changes: the listener now does nothing until native QR enrollment has stored an IPv4 host:port and strict SHA-256 fingerprint and pairing has stored a token. It constructs only `https://.../api/notify`, validates the self-signed leaf's validity and signature, compares the SHA-256 digest in constant time, retains Android's default hostname verifier for the IP SAN, and disables redirects. Failed requests disconnect the connection. No WebView or download path was changed in this substep.
- Validation: generated `SokoNotificationListener.java` was extracted to `/tmp` and compiled with `javac -source 8 -target 8` against Android SDK 35; `bash -n scripts/build_apks.sh` and `git diff --check` passed. An installed Android runtime, valid/invalid certificate handshakes and other platform checks remain for 05d2c/05d3. No signed APK or release was produced.
- Android [HttpsURLConnection documentation](https://developer.android.com/reference/javax/net/ssl/HttpsURLConnection) confirms that its default hostname verifier checks the requested hostname when not overridden. The WebView `proceed()` path and native DownloadManager file path remain unpinned; 05d2 and Step 05 remain open.
- Stop: 05d2b and later steps were not started.

### 2026-12-12 — Step 05d1 complete

- Revalidated: the desktop QR omitted the certificate fingerprint and native URI advertised `tls=0`; the generated Android bridge exposed `saveCertFingerprint` to JavaScript, so an unauthenticated pairing response could silently replace the pin. The companion scanner also accepted native URL parameters without a camera scan. Existing WebView `onReceivedSslError` calls `proceed()` for a matching fingerprint, and the notification HTTPS client has a permissive hostname verifier; both remain 05d2 work.
- Changes: desktop native QR now includes the bridge's SHA-256 fingerprint and advertises TLS. The generated Android bridge validates IPv4 host, port and fingerprint, shows an Android confirmation with the new and previously trusted fingerprints, and commits host and pin together only after approval. Native pairing requires an in-app QR scan; it forces HTTPS/WSS, restricts connection to the enrolled host, rejects response fingerprints that differ from the stored pin, and no longer accepts network-driven pin replacement. Unpairing preserves the bridge identity pin; changing desktops requires a new scan and confirmation. Browser mode retains its existing path for 05e.
- Validation: extracted generated `MainActivity.java` compiled with `javac -source 8 -target 8` against Android SDK 35 using minimal local stubs; `bash -n scripts/build_apks.sh`, desktop TypeScript/Vite build, companion inline JavaScript syntax check, and `git diff --check` passed. The universal QR suite passed 16/16 outside the sandbox; inside the sandbox one test could not read network interfaces. No signed APK or installed-device test was run.
- Limits: Step 05d1 establishes enrollment but does **not** yet make WebView/WSS or native background HTTPS pin enforcement complete. Android's [WebView SSL error API](https://developer.android.com/reference/android/webkit/WebViewClient#onReceivedSslError(android.webkit.WebView,android.webkit.SslErrorHandler,android.net.http.SslError)) recommends cancelling errors; 05d2 must replace the existing `proceed()` path with a supported trust architecture. Mixed content, legacy plaintext clients and URL credentials remain for later transport steps. No release readiness is claimed.
- Stop: 05d2 and later steps were not started.

### 2026-12-12 — Step 05c applicability review complete

- Revalidated the release target: `scripts/build_apks.sh` compiles generated Java/WebView APKs; the Flutter source is not part of that build and Flutter/Dart remain unavailable on PATH. The Flutter QR parser accepts fingerprint text but does not connect. Its pairing screen only displays the parsed host/PIN and claims pairing in a snackbar; `MobileBleService` simulates scanning and packet sends. Searches across `apps/mobile/lib` found no Flutter bridge HTTP/WebSocket client, `HttpClient`, `WebSocket.connect`, or certificate callback to pin. A separate Flutter `HotspotFileServer` serves phone files over HTTP with a URL token; that dormant and distinct transfer surface remains in the transport/transfer review.
- Decision: no Flutter certificate pinning code can be wired to a real bridge connection in the current shipped APK path. Adding a standalone verifier here would not protect the distributed client. Mark 05c complete as **not applicable to the configured release**, not as proof of Flutter security. If Flutter becomes a release target, this substep must be reopened and implemented against its real network client before release.
- The generated Java/WebView client is the active native Android target. Its SSL-error handler compares a stored fingerprint, and its notification sender creates an `HttpsURLConnection` with a custom trust manager and permissive hostname verifier; enrollment and complete pin enforcement require a dedicated 05d run. Browser trust and cross-client runtime evidence follow in 05e.
- Validation: read-only source/build-path inventory and `git diff --check`; no Flutter or Android build/runtime test was run. Stop: 05d was not started.

### 2026-12-12 — Step 05b complete

- Revalidated Electron behavior: `certificate-error` previously accepted every certificate for `localhost`/`127.0.0.1`, while the renderer used HTTP/WS on port 8766. The desktop's local identity file was not pinned, and the settings copy claimed TLS was already active.
- Changes: Electron now uses the session certificate verification callback for every local TLS connection, validates the peer X.509 certificate against the protected local bridge certificate/key and a persistent userData fingerprint pin, and leaves other hosts to Chromium's normal verification. The first pin is enrolled from the local config identity; a changed identity is blocked until the owner reviews the old/new fingerprints in a main-process dialog from Settings. The dialog's expected fingerprint is checked again before writing the new pin. Electron renderer bridge traffic now uses HTTPS/WSS; the plaintext development browser path remains for Step 06. The old localhost-wide certificate exception was removed.
- Validation: four isolated certificate-trust tests passed (initial enrollment, persistence, spoofed localhost peer, changed identity, explicit re-enrollment, malformed/missing pin and identity). Desktop TypeScript/Vite production build and main-process syntax check passed; `git diff --check` passed. The build retains its existing large-chunk warning. No installed Electron runtime or live bridge TLS smoke test was run.
- Limits: the main-process bridge-alive probe still uses HTTP and is addressed in Step 15; no untrusted renderer/IPC audit was performed beyond restricting the new enrollment IPC to the Settings main frame (Step 14). Chromium caches verification results, so Settings instructs a restart after re-enrollment. Flutter and browser enrollment remain in 05c–05d; Step 05 and LAN readiness remain open.
- Stop: 05c and later steps were not started.

### 2026-12-12 — Step 05b CI correction

- GitHub Actions runs for `c26886f` and `ecd3517` failed in `Run Full Integration Tests`: `tests/test_swarm_visualizer.js` imports `ConnectionManager` in Node, where the new Electron `bridgeUrl` initializer accessed `window` before checking its existence. The same unguarded check also appeared in the WebSocket error fallback.
- Correction: guard both Electron environment checks with `typeof window !== 'undefined'`. The Node path keeps the existing WS URL; an Electron renderer still selects WSS. The failing swarm suite passed locally (36/36), the desktop production build passed, and the newer CI run was confirmed to have the same error. A fresh CI run after this correction remains to be observed.

### 2026-12-12 — Step 05a complete

- Revalidated certificate engine: the old fallback could write a public key in place of a certificate, existing near-expiry or invalid pairs were silently replaced, external certificate generation used shell command strings, and permission errors were ignored. Electron still accepts any localhost certificate; Flutter/browser trust remains unverified. These client issues are reserved for 05b–05d.
- Changes: `TlsEngine` now generates a valid self-signed certificate using argument-safe OpenSSL invocation, validates certificate/key match, self-signature, validity, loopback SANs and generated LAN SANs, protects the private key and certificate directory on POSIX, and rejects partial, symlinked, mismatched or near-expiry identities without silently changing their fingerprint. No live certificate or key was inspected or rotated.
- Validation: `npm test --prefix packages/security` passed (22 existing security tests and six new isolated TLS lifecycle tests). The new tests cover SANs, persistence, permissions, incomplete/mismatched files, near expiry, malformed LAN input and symlinks. `git diff --check` passed. No live bridge or installed-client test was run.
- Limitation: fresh certificate creation now requires a working OpenSSL executable, including on Windows; Windows generation and key ACL behavior remain unverified. A certificate within seven days of expiry stops bridge startup until an explicit identity recovery/re-enrollment procedure is provided in later Step 05 work. No client pinning has been implemented yet, so Step 05 and LAN readiness remain open.
- Stop: 05b and later steps were not started.

### 2026-12-12 — Step 04 complete

- Evidence and design: [TRANSPORT_THREAT_MODEL.md](TRANSPORT_THREAT_MODEL.md) inventories all bridge HTTP routes, inbound WebSocket packet families, CLI whitelist, agent and file paths, current gates and host effects. It defines per-device capabilities, loopback/LAN and browser/native boundaries, Host/Origin admission, v2 enrollment and credential migration, a one-use WebSocket ticket handshake, initial resource limits and adversarial acceptance cases.
- Revalidated findings: loopback HTTP/WS is implicitly authorized; remote HTTP accepts `?token=`; WebSocket upgrade omits Host/Origin validation; active PIN and pair-status credentials, live audio and several mutations have no route-level bearer gate; the five-name privileged-packet list does not cover all effects. `test` and `agy-test` remain in the remote CLI whitelist. These are documented findings, not fixed controls.
- Validation: source-level route/packet inventory and `git diff --check` only. No live bridge or security test was run; implementation and runtime proof belong to Steps 05–12.
- Stop: Step 05 was not started. Step 03 external follow-up remains open as recorded above.

### 2026-12-08 — Step 01 complete

- Revision: `cd5430a3c5fed5011234be3facffe4756153da57`.
- Evidence: [PRODUCTION_READINESS_BASELINE.md](PRODUCTION_READINESS_BASELINE.md) maps all 14 audit IDs, unnumbered risks, configured target scope, existing APK identities, and unresolved release decisions.
- Changes: documentation only; no remediation or unrelated code changes.
- Validation: crypto 17/17, security unit 22/22, middleware 36/36 passed; desktop frontend build passed with a chunk-size warning; three local APK signatures verified. Existing dependencies were used.
- agy: completed authorized audit-only inventory; source payload expansion was rejected by automatic approval review and was not sent.
- Remaining checks: live bridge/LAN, clean builds, installed-platform/upgrade behavior, published artifact lineage, external release settings, and vulnerability/license assessment. Full bridge tests deferred because startup touches host-connected discovery/services and isolation is incomplete.
- Decisions carried forward: actual Android distribution/key migration, supported platform/shell list, and disposable integration environment. None blocks Step 02; identity recovery in Step 03 requires owner evidence.
- Stop: Step 02 was not started.

### 2026-12-08 — Step 02 complete

- Base revision: `cd5430a3c5fed5011234be3facffe4756153da57`; changes remain uncommitted. Preserved the existing Step 01 documentation.
- Finding revalidation: S-01 defaults were present in the APK builder, release workflow, exporter, and verifier, in addition to the committed key and encoded example. Those supporting paths were included to prevent fallback behavior from remaining active.
- Changes: deleted `scripts/keystore/soko.keystore`; replaced `.env.signing.example` with empty placeholders; ignored local keystore/container/export formats. Removed workflow credential defaults. Added `scripts/signing/release_signing.sh` to validate exactly one explicit key source, alias, store password, and key password before build side effects. Removed automatic `.env`/`.env.signing` loading, repository/debug fallback, and implicit key generation. Signing tools receive password environment variable names; tracing is disabled before secret expansion.
- Supporting tools: exporter now requires explicit source/new destination, writes mode 0600, refuses overwrites, and never prints private material. Verifier requires an independently trusted public `ANDROID_SIGNING_CERT_SHA256` rather than opening the compromised repository key. Updated README/APK instructions and added [release signing setup](RELEASE_SIGNING.md).
- Validation: `APKSIGNER=/home/saurabh/Android/Sdk/build-tools/36.0.0/apksigner python3 tests/signing/test_release_signing.py` passed all 6 test groups with no skips. Cases cover file/relative/base64 inputs, unset/empty/ambiguous inputs, invalid base64/non-keystore data, wrong alias/store/key passwords, missing files/directories, disabled implicit environment loading, no build-counter mutation on rejection, permissions, cleanup, no secret output (including tracing), exporter overwrite rejection, actual disposable APK signing, matching/mismatched/missing/malformed verifier fingerprints.
- Initial test failures were fixture issues (whitespace matching in the secret-output assertion and an APK fixture lacking a compiled Android manifest); both corrected before the successful run. No product defect was concealed by those test corrections.
- Additional checks: Bash syntax and `git diff --check` passed; key/export ignore patterns verified. Targeted current tracked-content scan found no old key bytes/base64, default credentials, or private PEM markers. Example signing values are all empty. This was a targeted signing scan, not a comprehensive secrets audit.
- agy: supplied a generic disposable-key test checklist without repository/source payloads; primary agent implemented and reviewed the security changes.
- Limits: no production APK rebuild, release publication, external CI-secret change, Windows execution, full history cleanup, or key rotation. ShellCheck was unavailable. Existing ignored local `.env.signing` was deliberately left untouched and is no longer automatically consumed. Explicitly providing the old identity is still possible; Step 03 must resolve identity recovery and continuity. Current-tree cleanup alone does not close S-01.
- Next eligible step: 03. Its owner/distribution prerequisites are listed in the baseline; prepare concrete recovery work before requesting any required authorization.
- Stop: Step 03 was not started.

### 2026-12-09 — Step 03a complete; recovery remains open

- Base revision: `b396d25b89423438b34978dd81778d85779105ee`; Steps 01–02 were committed and pushed previously. This run changes documentation only and will create a normal local commit as requested, without pushing or releasing.
- Evidence and procedure: [SIGNING_RECOVERY.md](SIGNING_RECOVERY.md). Remote heads/tags confirmed through SSH; public release metadata retrieved without authentication; nine public release APKs signature-verified successfully using SDK 36.0.0 and deleted from temporary storage afterward.
- Finding: historical key remains reachable in main/backup/tag histories. Published v1.0.1, v1.0.2, and v1.0.5 APKs use three distinct signer fingerprints. This supersedes the baseline's unknown public distribution status; no installation continuity was inferred.
- Owner clarified that only they use the app and it has never been enrolled in Google Play. Direct-distribution identity replacement is the applicable path; fresh reinstall/data preservation and protected-storage decisions remain pending.
- agy: generic recovery checklist completed without repository/key payloads. Official Android/GitHub guidance reviewed locally to correct oversimplified rotation assumptions.
- Validation: public APK checks all exit 0; document links/coverage and diff whitespace checked before commit. No application test rerun needed for documentation-only changes.
- Limits: GitHub CLI is unauthenticated; public API and Git reads worked. Private settings/CI secrets/device state not inspected. No key generation/rotation, CI-secret changes, installed-app changes, history rewrite, push, or release.
- Step 03 is not complete: 03b needs explicit reinstall/storage decisions, followed by migration and cleanup evidence. Scope divided into bounded substeps; 03a is the only substep worked this run.
- Stop: 03b and Step 04 were not started.

### 2026-12-09 — Step 03b prerequisite update

- Owner explicitly approved a fresh reinstall; in-place signing-update continuity is no longer required. No device was changed.
- Proposed local key location: `~/.config/soko/signing`, outside Git with restricted permissions. Separate encrypted backup destination/method requested; answer pending. No key or password has been generated, and no secret-store/CI changes were made.
- Updated recovery procedure to reflect the approval. Step 03b remains open until protected storage, backup recovery, and signing configuration are established and verified.
- Validation: documentation consistency and diff whitespace only; no executable changes or test rerun.
- Stop: waiting for the backup/storage decision; Step 03c not started.

### 2026-12-09 — Step 03b local identity provisioned; not yet complete

- Owner selected `~/.config/soko/signing`. Created a new protected PKCS12/RSA-4096 identity only after confirming the directory did not exist. No previous key was overwritten.
- Public certificate SHA-256: `86b54efea8477adf9b09bf9b7405d2ca12a5f5a3173912f7c742febf739cfbed`; alias `soko-release-20261209`. Private key and generated credentials remain outside Git, in a 0700 directory with 0600 files. Owner is the custodian.
- Validation: preflight, real disposable APK signing/expected-signer verification, saved-environment reload, ownership/permissions, and all six signing regression groups passed. Temporary APK fixtures removed; no secrets printed or sent to agy.
- agy provided a generic provisioning checklist only. Documentation records public metadata and local loading instructions; no private material committed.
- Remaining: separate encrypted backup destination/recovery test, retirement/review of ignored legacy local credentials, external CI access/secret migration, and verification of the expected-certificate release gate. Step 03b remains open; do not generate another key on resume.
- No application reinstall, release build/publication, push, or history rewrite. Step 03c not started.

### 2026-12-09 — Step 03b local encrypted backup verified

- Owner requested an encrypted local file to copy later. Created `~/soko-signing-backups/soko-signing-20261209T165320Z.tar.gpg` and SHA-256 sidecar; separate random password is in `~/.config/soko/signing/backup-passphrase.txt`. All remain outside Git with restricted permissions.
- Recovery check: decrypted archive, exact restoration of all four signing files, signing operation with restored private key, and expected certificate comparison passed. Temporary decrypted files removed; no secrets printed or committed.
- Working key and encrypted backup are currently on the same computer. Off-machine copying and separate password storage are owner follow-ups, not completed disaster-recovery protection.
- Documentation updated with paths, public checksum, recovery instructions, and remaining Step 03b work. No application tests rerun for this backup/docs task; actual backup recovery was exercised.
- Remaining: legacy local/CI input retirement, CI access/configuration, and expected-certificate gate. No push, release, history rewrite, or Step 03c work.

### 2026-12-09 — Actions signing gate implemented; authentication needed

- User requested Actions configuration. Workflow pins the new public certificate fingerprint; preflight rejects missing/malformed/mismatched pins and the APK builder verifies each output signer.
- Validation: all seven signing regression groups passed; local replacement identity passed the stricter preflight; Bash syntax, workflow YAML, secret references, expected fingerprint, and unchanged release triggers verified. agy provided a generic test checklist only.
- Blocker: GitHub CLI is not authenticated, including outside the sandbox. Owner login requested. No remote secrets have been set; do not report Actions signing as fully configured until upload metadata and subsequent runner validation are available.
- Changes include workflow/helper/test updates and documentation. No release workflow dispatch, tag, or release. Step 03b remains open; Step 03c not started.

### 2026-12-09 — Actions secrets uploaded and configuration verified

- User completed GitHub login. Verified repository administrative permissions and revalidated the protected local signing identity before upload.
- Updated exactly `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` as repository Actions secrets in `Saurabh-singhx/soko` through standard input. GitHub confirmed updates at 17:08:04Z–17:08:07Z; no secret values printed or committed.
- Read remote master workflow and confirmed byte equality with the tested local workflow and the replacement public certificate pin. No unrelated secret/account changes.
- Configuration stored successfully; runner use is untested because no release workflow was dispatched. No tag/release created. Local legacy credential retirement and controlled runner validation remain open; Step 03b not yet closed.
- Documentation updated to replace the prior authentication blocker with upload evidence. No application tests rerun: executable code is unchanged from the seven-group passing run.

### 2026-12-11 — Local legacy credential retired; no-release runner workflow added

- Revalidated ignored `.env.signing` in memory: its decoded key certificate matched the exposed v1.0.5 signer. Deleted the old local credential file and temporary decoded key; no credential contents printed. Replacement key/backup untouched.
- Added manually dispatched validation workflow with read-only permissions. It runs shared private-key/fingerprint preflight and produces no APK or artifact. It cannot publish a release.
- Seven signing test groups passed; workflow YAML and no-build/no-publish structural checks passed.
- Runner validation did not run: `gh auth status` reports stored GitHub token invalid. No secrets changed and no workflow was dispatched. Re-authentication is needed before manually dispatching only the dedicated validation workflow.
- Step 03b is complete. Step 03c is next and remains unstarted. No release or tag.

### 2026-12-11 — Step 03b complete after successful runner validation

- Removed ignored legacy `.env.signing` after verifying its signer matched the compromised public v1.0.5 certificate. Temporary decoded key deleted; no secret value was printed.
- Added and pushed a manually dispatched, read-only workflow solely for key/fingerprint preflight. Reauthenticated GitHub CLI via device login; run [48816130805](https://github.com/Saurabh-singhx/soko/actions/runs/48816130805) succeeded. The log contained the expected success message and no matches for locally held passwords or encoded key data.
- Existing local backup recovery test and private permissions remain verified. Owner should still copy encrypted archive/checksum off-machine and store its password separately.
- Step 03b complete: protected key, backup recovery, CI secrets, local legacy input retirement, fingerprint gate, and runner access verified.
- Next is Step 03c only: private candidate APKs, app-data backup, and approved fresh reinstall. No release or history rewrite.

Append one record per implementation run:

```text
Date / revision:
Selected step (or substep):
Status: in progress | complete | blocked
Finding revalidation:
Changes and files:
Validation commands and observed results:
Checks unavailable / remaining risks:
Blocker or decision needed:
Next eligible step (do not execute in this run):
```

Resume instruction: “Read docs/PRODUCTION_READINESS_PLAN.md and its latest progress entry. Execute only the next eligible numbered step, use agy for approved simple subtasks, record validation and status, then stop.”


### 2026-12-11 — Step 03c deferred; Step 03d rehearsal

Owner requested leaving the reinstall step and moving on. Prepared an isolated history rewrite with git-filter-repo 2.47.0; 873 blobs reachable from rewritten branches/tags passed targeted signing-material scanning. All-ref scanning revealed retained local Codex checkpoint copies; these and the local backup branch require explicit handling. Remote heads/tags were inventoried without modification. See HISTORY_CLEANUP_REHEARSAL.md for before/after refs and execution prerequisites. No remote rewrite, release setting change, release deletion, or device action was performed. Step 03d remains in progress; 03c is deferred, not complete.


### 2026-12-11 — Authorized history rewrite applied

Owner authorized necessary cleanup. Atomic expected-old-ID updates rewrote main/master and all five version tags while release automation was disabled; workflow restored with no release triggered. Fresh remote and local scans each passed across 877 blobs. Current application source tree was preserved exactly; safe signing example restored. Local backup branch sanitized, secret-retaining checkpoint refs removed, reflogs expired, old key object pruned. Corrected the earlier invalid rehearsal table; actual ref manifest is in HISTORY_CLEANUP_RESULT.md.

Closed PR #1 still retains a GitHub-managed old ref. No listed forks/caches; existing release assets and 30 binary workflow artifacts retained, without a complete content scan. Support-request draft prepared but not sent. Step 03d remains open for host-side follow-up; do not claim all historical copies erased. Step 03c remains deferred. No new release or device action.


### 2026-12-12 — Step 03d host-side follow-up assessed

Rechecked remote refs: rewritten branches/tags remain; GitHub-managed closed PR #1 still points to the old commit. GitHub API reports no forks or Actions caches and 30 named binary artifacts. Current release workflow upload paths and Electron packaging rules do not include signing key files, but existing binaries were not exhaustively inspected. No artifact/release deletion or support message was sent. GitHub's host-side PR/cache cleanup requires a support case; the prepared request remains in HISTORY_CLEANUP_RESULT.md. Mark Step 03d open for this external action. Step 03c remains deferred at owner request. Next independent work may start Step 04 in a separate run, without claiming Step 03 complete.
