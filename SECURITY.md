# Security Policy

`bloodstack-edge` (`bloodstack_edge`) — Edge isolates for Blood: per-request contexts, capability grants, and resource budgets, designed to map onto freestanding wasm32 instances.

This package follows the
[Bloodstack umbrella security policy](https://github.com/0xLulzSec/bloodstack/blob/main/SECURITY.md).
Where this file is stricter, this file wins for this package.

Blood is early pre-alpha, and this package inherits that reality.
Nothing here is audited or certified. The Blood package is a per-request isolate policy and budget model; `sandbox/edge_sandbox.py` is a real Linux enforcement host for it (fresh worker process per dispatch, user/mount/network/pid/ipc/uts namespaces, pivot_root, seccomp, capability drop, rlimits, host wall-clock kill, fail-closed with no unsandboxed fallback). That is enforcement, not proof: it has not been audited, and a deployment that does not use it must still enforce the grants, scopes, budgets, and deadlines itself. Host-held secrets must never reach a handler beyond a gated `secret_get` / granted `caps.secret`. Deny-all by default is the intended posture; a grant you widen is your deployment's decision.
Do not treat a green test or lint result from this package as a
security audit of your own code.

## Reporting a vulnerability

> Private security contact: anonymous@rebirth666.com

**Do not open a public issue for a security vulnerability.**

Report it privately through this repository's GitHub private
vulnerability reporting form (Security tab → Report a
vulnerability) or, if that form is unavailable, through the
[Bloodstack umbrella security policy](https://github.com/0xLulzSec/bloodstack/blob/main/SECURITY.md)
private route. Do not disclose publicly while waiting for a
private route to answer.

A useful report includes:

- the package name and exact version, and the Blood toolchain version
  (`blood --version`);
- the affected component and the security property that fails;
- a minimal reproduction: code, configuration, and steps;
- the impact you observed, and the conditions needed to trigger it.

Please do not include real credentials, tokens, or private data from
third parties. Redact secrets and use synthetic values.

## Responsible disclosure

- Coordinated-disclosure window: **90 days** from the private report,
  or until a fix is released, whichever comes first. If a fix needs
  longer, maintainers will say so in the private thread and agree a
  new date with the reporter.
- Do not access, modify, or exfiltrate data that is not yours while
  testing. Test against your own installation and your own data.
- Do not run denial-of-service tests against infrastructure you do
  not own.
- Good-faith reporters are credited in the advisory and changelog,
  unless they ask not to be named.
- There is currently **no paid bug-bounty program**.

## What to expect from maintainers

Targets for an independently maintained project, not an SLA:

| Step | Target |
|---|---|
| Acknowledge a private report | within 7 days |
| Confirm or dispute the issue, with reasoning | within 14 days |
| Fix released, or a dated plan shared with the reporter | within 90 days |
| Public advisory with the fix | together with the fixed release |

## Supported versions

| Scope | Supported |
|---|---|
| This package | The **latest released version**, on the Blood toolchain version stated in its release notes. |
| Older releases | **Not supported.** Security fixes land in a new release; upgrade to the latest. |
| Unreleased branches and forks | Not supported. |
| Before the first tag | Only the current `main`; no version is labeled shipped. |
| Blood itself | Upstream — report toolchain vulnerabilities to the Blood project. |

## Declared surface

- Capabilities (`caps`): none (`caps: []`)
- FFI / native bridges: declared FFI symbols only: `edge_*` (see `package.blood`)
- Dependencies: none (`deps: []`); the sandbox host is Python stdlib only and shells out to `unshare` (util-linux)
- External services / data leaving the machine: none of its own — fetch, KV, and secret access happen only through host gated calls the caller implements; the sandbox worker has no network namespace route and raw socket syscalls are seccomp-denied, fetch is host-mediated through an operator-supplied fetcher
- Sandbox residuals: no cgroup delegation is assumed, so memory is capped per process, not in aggregate across forked children (process-tree count and wall-clock kill bound them); the worker uid is 0 inside its user namespace (one uid can be mapped without `newuidmap`) but with zero capabilities, `no_new_privs`, and mount/namespace syscalls seccomp-denied; the sandbox code directory is readable at `/edge` (it contains no secrets); fuel is cooperative (a handler can disable tracing) and the wall/CPU kill is the real bound

Anything beyond this declared surface is a defect; report it as above.

## Secret redaction limits

Redaction of known secret values from logs, response body, and
headers (including detection of casing, reversed, rot13, hex,
percent-encoded, base64, fragmented, and separator-drip forms)
is defense in depth against accidental echo. It cannot stop a
handler that legitimately read a secret through `secret_get`
and deliberately exfiltrates it with an arbitrary encoding, a
cipher, or one character per response. The `Secret` grant is
therefore a trust decision: grant it only to handlers trusted
with the raw value, scope it to the exact secret names needed,
and prefer host-side use of secrets (signing, upstream auth)
over returning them to handler code where the deployment
allows.

## Supply chain

- Dependencies are pinned and minimal; this package currently
  declares none (see Declared surface). Adding one requires review
  of its provenance and maintenance, and it must be pinned to an
  exact version.
- No install-time scripts and no vendored binaries without source
  and license.
- Until a signed release with published checksums/provenance
  exists, no release artifact of this package is claimed signed or
  verified; when one ships, verify the checksum/provenance stated
  in its release notes before use, and fail closed on mismatch.

## Scope

In scope: this package's code and its published release artifacts.
Out of scope: the Blood toolchain itself (report upstream),
third-party services this package merely connects to, and
vulnerabilities that require an attacker to already control the
machine, the deployment environment, or the application's own
secrets. When in doubt, report privately and let maintainers triage.
