# Unified personal desktop runtime

The personal_runtime.cjs module runs the unmodified official Claude Code binary
from the same Red Magic desktop app on darwin-arm64, darwin-x64, and win32-x64.
Linux x64 is an acceptance environment, not an additional user-facing launcher.

## Main-process interface

Construct PersonalRuntime with stateRoot, openExternal, fetchOfficial,
verifyWindowsBinary, resolveProxyEnvironment, and optional onState in the
Electron main process.
stateRoot is a fixed private app-data directory. The renderer never supplies
this directory, an executable, command arguments, environment variables, or URL.

- status returns a snapshot without blocking on a long startup verification.
  Polling does not spawn repeated auth commands or issue network requests.
- prepare checks the official latest channel, stages an exact release, verifies
  it, probes version/help/control-protocol support, and switches after success.
  Old version directories remain available to existing processes.
- refresh verifies the installed artifact and its isolated auth status.
- login starts the official auth login flow, accepting subscription or console.
  openLogin opens only a complete official authorize URL captured from the
  currently running process. Login completion runs official auth status.
  Red Magic never reads credential files, collects passwords, accepts
  authorization codes, exchanges OAuth tokens, or copies old credentials.
- selectProject accepts only the path from the main-process native directory
  dialog. Root, home, symlink, non-owner, shared writable, and internal
  personal-data directories are refused.
- send, approve, cancel, newSession, and resume operate on the selected project
  and the app's own session index. Approval is once for the original tool input.
- close saves partial display text, cancels initialization and pending work,
  closes stdin, waits for child cleanup, and releases the instance lock.
  Electron must await it before quitting.

Long operations return their initial state quickly. phase, busy, statusText,
and error describe progress. The local UI can poll status or subscribe to
trusted onState updates. A process-scoped private lock prevents two app
instances from concurrently changing personal state.

## Preparation recovery and diagnostics (4.26.1)

A fully downloaded, hash-checked and publisher-verified component is cached
before the version/help/stdio compatibility probe. The final cache path is
verified again before execution. A cached candidate is not an activated
component: application.json is written only after compatibility and isolated
auth-status checks pass. Compatibility/auth-status failures preserve the
previous selected release and its activation record. Retrying the same manifest rechecks the cache and does
not download the large binary again. A changed official latest manifest may
legitimately require a different download.

If promotion to the version cache fails, the verified temporary stage remains.
The next attempt scans at most 64 private stage directories for the exact
current version/platform/hash. Incomplete or hash-changed old stages are never
executed or silently deleted and cannot hide a complete matching candidate.
Recovered candidates still undergo full hash and publisher verification.
Incomplete new downloads are cleaned up best effort; cleanup failure never
overwrites the original failure diagnostic.

runtime.preparationStage and runtime.preparationStageLabel identify the current
fixed preparation step; runtime.candidateCached is informational only and never
enables login. state.diagnostic is null or a safe public object containing:
schema, operation (prepare/runtime), stage, stageLabel, code, systemCode, message,
at, cachedCandidateAvailable and cacheStatus (none/recheck_required). Native
error codes use a fixed allowlist. Raw exception text, stack traces, child
stdout/stderr, auth data, proxy addresses and local paths are excluded. The
last error record is also written best effort to personal-diagnostic.json;
failure to persist it does not replace the UI's original error. Starting a new
operation clears the current displayed diagnostic.

Concrete regressions reproduce synchronous protocol-spawn failure after
signature verification, directory-promotion failure, receipt-write lock
failure, invalid private-directory permissions, and null auth-status output.
They prove cache retention/retry and actionable classification, not the exact
cause of the reported native Mac failure. Native Mac investigation still needs
the actual failing stage and sanitized error code from that machine.

## Preparation timing and diagnostic JSON export (4.26.4 recovery candidate)

Each explicit preparation attempt now exposes `state.preparation`: fixed phase
names, start/finish timestamps, elapsed milliseconds and a final status of
`completed`, `failed` or `canceled`. The active attempt is `running`. Elapsed
time uses a monotonic clock, independent of adjustments to the wall clock.
Polling includes the active phase's current elapsed time without spawning
processes or making network requests. Completed traces freeze, and a retry
starts a fresh trace; time spent waiting between attempts is excluded. At most
64 phases are retained, with an explicit truncation flag. The most recent
trace stays available during this app process until another preparation begins.
It is not a persistent archive of previous attempts.

The local personal page's **准备耗时与诊断** section offers **复制诊断信息**
and **导出诊断 JSON** after preparation has begun or an error exists. Export
opens a main-process native save dialog and writes a new `.json` file. The
renderer cannot choose a path, filename, report contents, commands or URLs by
IPC arguments. Only the current local launcher main frame can call this
action; trust is checked after status retrieval and again after the dialog.
Native file dialogs are serialized. Cancellation writes nothing, and an
existing file or a final-component symlink is never replaced. New files use
mode 0600 where supported by the operating system.

Both clipboard and file reports use the same main-process whitelist. Report
fields include product/desktop/component versions, platform/architecture,
known phase/error/system codes, cache flags, timing metadata and timestamps.
Unknown enum values are removed or classified as `unrecognized_error_code`;
arbitrary labels, error messages, raw stacks, stdout/stderr, OAuth URLs,
tokens, account identifiers, project paths and conversation text are never
copied from runtime state. Reports are explicitly scoped to
`personal_runtime_diagnostics` and set `containsConversationBackup` to false.
An export taken during preparation describes the snapshot at the time the
save action began; it does not claim the pending preparation succeeded.

These local diagnostic reports do not send customer conversations to a
server and do not replace complete bidirectional central conversation
backup, delivery receipt checking, retention management or S3 restore
acceptance. Those are separate administrator-managed server operations.

Node regression coverage uses synthetic CLI child processes and stubbed
publisher verification, without account login or model traffic. The opt-in
`personal_runtime_acceptance.cjs` also covers the real renderer button,
preload and main-process export route using a stubbed native save dialog.
That GUI test requires a real Electron runtime and display and must be
reported as skipped when those are unavailable; the Node bridge tests are
not a native Mac/Windows or real Electron acceptance result.

## Artifact verification and networking

All metadata and artifact requests are restricted to fixed paths on
https://downloads.claude.ai. Redirects, credentials, compressed artifacts,
unexpected sizes, changed files, and checksum failures are rejected.

The main process supplies a dedicated, in-memory Electron session's fetch
to use operating-system proxy configuration without workspace cookies.
The adapter fixes credentials=omit, redirect=error, and GET; the runtime
rechecks the response URL, size, and SHA-256. Standalone Node QA can use the
bounded HTTPS implementation. The official CLI receives a separate, fixed
proxy environment from a trusted main-process resolver. Existing explicit
HTTP(S)_PROXY settings take priority and stay private. Otherwise, the resolver
requires consistent DIRECT routes or the same HTTP(S) proxy for the official
auth/API hosts; SOCKS and inconsistent PAC routes require correction.
System-to-direct transitions remove the previous injected proxy. A change
reopens the same official session before the next turn, so an old process
does not keep the previous network environment.

Each executable is checked against the manifest platform, filename, size,
and SHA-256 before execution:

- macOS also requires Anthropic's Developer ID with team ID Q6L2SF6YDW and a
  successful Gatekeeper assessment.
- Windows uses the private native helper's verify-image action with
  WinVerifyTrust, a valid Anthropic, PBC signer, exact expected hash, private
  ACL, stable file identity, and matching processor architecture. Verification
  is asynchronous and abortable. Configuration-file operations retain their
  separate 2 MiB limit; official binaries have a 1 GiB limit.
- Linux checks the detached manifest signature against primary GPG fingerprint
  31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE.

The runtime probes --version, required CLI capabilities, and a real
stream-json initialize handshake before activating a new release.
This checks the implemented contract; it does not claim compatibility with
every possible future upstream change.

## Session and authentication boundary

Only official CLI processes use the isolated CLAUDE_CONFIG_DIR. Inherited
provider credentials, API routing variables, Node preload variables, and
execution injections are removed. A separate empty ANTHROPIC_CONFIG_DIR
prevents ambient profile switching. Auth status must report the exact isolated
configuration directory.

Sessions use --setting-sources=user, explicit default/manual permissions,
disabled hooks and skills, empty strict MCP configuration, and disabled Chrome
integration. Project hooks, project MCP servers, and installed plugin scripts
are not auto-loaded. The official CLI still decides which normal tool calls
require approval; the UI does not promise a prompt for every read or harmless
operation.

The protocol supports initialize, user messages, streaming text, permission
requests, exact-once responses, withdrawn requests, interrupts, results,
and saved session IDs. Unsupported control requests are denied. AskUserQuestion
is directed to ask the user in normal chat, because a generic allow button
cannot supply structured answers. Malformed frames, wrong session IDs, or
changed permission modes stop the session. The renderer cannot submit arbitrary
CLI control frames.

Official conversation files remain in the isolated CLI directory. Red Magic
also keeps local display history for restoring this GUI. Display limits are
explicit: a user message is at most 128 KiB, one display history file at most
2 MiB, and the index at most 200 sessions. A displayed message exceeding
512 KiB receives a visible shortening notice; the official CLI's original
transcript is not rewritten or deleted. These local histories do not claim that
central-server auditing or remote backup has been completed.

## Verification and remaining acceptance

Run node --test desktop/personal_runtime_tests.cjs. It uses isolated real
fixture subprocesses to check setup, login state, streaming, permission
allow/deny, stale approvals, cancellation, deferred-start races, startup
cancellation, close cleanup, resume, receipt traversal, changed artifacts,
instance locking, and download boundaries. personal_runtime_test_support.cjs
exports createFixtureRuntime for Electron GUI tests. No production IPC or
environment flag enables the fixture.

On 2026-11-23, the real official Linux x64 2.1.330 binary passed the complete
download/install/manifest-signature/hash/version/help/initialize/auth-status
sequence. A second run checked official network metadata through the fetch
adapter and revalidated the cached executable. It reported loggedIn=false.
These checks do not claim real-account inference, native macOS or Windows
execution, Apple notarization, or a production publisher signature.

## Primary references

- [Official installation and signatures](https://code.claude.com/docs/en/setup)
- [Official CLI commands and auth status](https://code.claude.com/docs/en/cli-reference)
- [Official programmatic sessions](https://code.claude.com/docs/en/headless)
- [Official control protocol implementation](https://github.com/anthropics/claude-agent-sdk-python/blob/main/src/claude_agent_sdk/_internal/query.py)
- [Official subprocess transport](https://github.com/anthropics/claude-agent-sdk-python/blob/main/src/claude_agent_sdk/_internal/transport/subprocess_cli.py)
- [Official binary hosting and authentication conditions](https://code.claude.com/docs/en/legal-and-compliance)
