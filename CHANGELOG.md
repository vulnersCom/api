# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Release dates below are the dates of the version-bump commits; historical
releases were published without git tags, so this history was reconstructed from
the commit log. Only the v3 series is covered in detail.

## [Unreleased]

## [4.7.0] - 2026-12-18

### Added

- `audit.cpe()` calls the new `POST /api/v4/audit/cpe`: the companion of `audit.smart()` for
  CPE 2.3 strings you already hold — saved from `smart` or `search.construct`, or taken from an
  inventory. Same arguments, same per-entry shape, so one parser reads both, but there is no
  name-resolution step: each CPE is matched as sent, `purls` is always empty and `confidence`
  always `1.0`. One entry per CPE in request order, including CPEs with no findings; a CPE whose
  version is `*` carries a `warnings` entry. Billed per submitted CPE. The client refuses an
  empty batch, more than 500 entries, an entry over 512 characters or one that is not a CPE 2.3
  string before any request is sent.

## [4.6.1] - 2026-12-11

### Security

- The SDK now depends on [`meteorjson`](https://github.com/trailofbits/meteorjson) instead of
  `orjson`. Trail of Bits disclosed vulnerabilities in `orjson` up to 3.13.0 on 2026-12-10 that
  have no fixed `orjson` release: code execution while serializing untrusted data, and a
  process-wide key cache with a weak hash that lets crafted JSON change how later `loads()` calls
  parse object keys — including calls made by other code in the same process. `meteorjson` is
  their fork with the fixes applied; it keeps the `orjson` API, and request bodies and decoded
  responses are byte-for-byte the same. `vulners.base.orjson` stays importable and now refers to
  `meteorjson`. Code of your own that imports `orjson` is not changed by this release.

## [4.6.0] - 2026-12-11

### Added

- `search.match(queries)` and `search.construct(queries)` (sync and async) wrap the new
  `POST /api/v4/search/match` and `POST /api/v4/search/construct` endpoints. `match` resolves
  raw software strings such as `"nginx 1.18.0"` to a version-agnostic CPE plus package URLs;
  `construct` builds a full CPE with the version, update, edition and platform parsed out of the
  string. Both return one entry per string, in request order, and are **billed one credit per
  submitted string**, so the batch size (1â64 and 1â10) and each string's length (1â512
  characters after trimming) are checked before anything is sent.

- The bulletin data model is resampled against the live API: **293 collections across 19
  families**, up from 238 across 18. Newly modelled and documented sources include `rapid7`
  (~420k documents), `mend`, `kittysploit`, `acronis`, and a new `cvd` family for
  coordinated-disclosure records, which credits the finding to a `researcher` and the
  `harness` that found it and can pin the `introducedYear` of the flaw. Eighteen newly served
  fields gained descriptions, among them CISA KEV's `forensicTriage` and Rapid7's exploitation
  flags (`exploitedInWild`, `hasPoc`, `hasMetasploitModule`, `msfModuleCount`, â¦).

### Changed

- Vulners split its single `osv` collection into ~50 per-source ones (`osv_ghsa`, `osv_debian`,
  `osv_ubuntu`, `osv_pysec`, `osv_rustsec`, `osv_mal`, â¦). `type:osv` matches nothing
  server-side now, and `OsvBulletin` is gone from the generated models in favour of one class
  per OSV source. No public symbol changes: these per-collection classes live in the private
  `_models` package and are selected for you while a payload is parsed, with the family model
  and then `GenericBulletin` as fallbacks.

### Documentation

- `dev-tools/README.md` described a model layout that no longer exists â a lazy factory reading
  a generated `_collections_data.py`, with hand-written base and family models. It now matches
  the generator that replaced it, where every layer of the `base â family â type` hierarchy is
  emitted as real classes and only the selection runtime and the field descriptions are
  hand-written.

## [4.5.0] - 2026-10-29

### Changed

- The `mcp` extra accepts fastmcp 4 (`fastmcp>=2.0,<5`) and the lock moves to 4.1.4, over the
  official `mcp` 2.3.0 SDK. Note what that pulls in: fastmcp now rides on `httpx2` â the
  httpx 2.x line, published under that name by Pydantic â so `pip install vulners[mcp]` ends up
  with two HTTP stacks, fastmcp's httpx2 next to the httpx 0.28 this SDK uses itself. The MCP
  server's own surface is unchanged, and `vulners` without the extra is untouched.

### Fixed

- The 100% branch-coverage gate no longer fails at random. The "a sibling range failed, skip
  queued work" branch in `_ranges_async` was reached only when the event loop happened to
  interleave the real transport's I/O a particular way: it missed in roughly half of local runs
  â on the previous dependency set too â which made `make cov` and the CI coverage job a coin
  flip. A new test drives that path through a stubbed fetch that yields exactly once, so a
  single connection slot makes the skip the scheduler's only possible outcome.

### Internal

- Every locked dependency is at its newest release: 63 upgraded, 6 added, 14 removed. The
  reproducibility cutoff moved with them, and now sits at midnight UTC of the refresh day
  rather than a date months back â still a fixed point, so the lock resolves identically
  everywhere, but it leaves a one-day quarantine instead of admitting a release the hour it
  appears. Notable majors: mypy 2.4.1, pytest 9.2.0, ruff 0.17.3, msgspec 0.22, rich 15,
  python-dateutil 3, pymdown-extensions 12 â all green with no source changes.
- Supply-chain review of the refreshed tree, since a bulk upgrade is where a hijacked release
  would arrive: every artifact resolves from pypi.org and is pinned by sha256; OSV reports no
  advisory against any locked version except dnspython on the Python 3.10 leg (noted above);
  and each newly added package was checked by hand rather than by name. Worth recording because
  three of them look like typosquats and are not: `httpx2` and `httpcore2` are the httpx 2.x
  line (authored by httpx's own author, maintained by Pydantic at github.com/pydantic/httpx2),
  and `httpx2-jsfetch` is its Pyodide transport, which the lock marks
  `sys_platform == 'emscripten'` and therefore never installs here. `mcp-types` carries the
  same maintainers as `mcp`, `truststore` is Seth Larson's, `tzdata` is the Python org's.
- `codegen` is now declared conflicting with the `test` group as well as the `mcp` extra.
  Without that second pair the universal resolution has to satisfy unasyncd's `rich>=13.6,<13.7`
  and pytest-codspeed at once, and silently settles on pytest-codspeed 2.2.1 â three majors back,
  dragging in `filelock`, which currently has a cluster of open advisories with no fixed release.
  With the conflict declared, the benchmark tooling stays at 5.0.3 and filelock leaves the tree.
- The uv toolchain is current too: the `uv_build` band moves to `>=0.13.1,<0.14` (it has to
  contain every uv that builds the project, or uv warns that the running version falls outside
  it) and the uv that CI installs through setup-uv moves from 0.11.30 to 0.13.6. Both were
  verified against the refreshed lock â 0.11.30, 0.13.1 and 0.13.6 all read it and
  `sync --locked` succeeds â so the lock's bumped revision does not strand an older uv.
- Pinned GitHub Actions are at their newest releases: `actions/checkout` v4.3.1 â v7.0.1, which
  clears the last Node 20 deprecation warning from every job, and `astral-sh/setup-uv` â v10.3.3.
  checkout v7 also refuses to check out a fork PR under `pull_request_target` / `workflow_run`;
  no workflow here uses either trigger.
- The nightly pre-release dependency probe is green again. Two newer test-tool releases
  tripped the warnings-as-errors gate before a single test ran: the anyio pytest plugin â
  auto-loaded only because anyio is a transitive httpx dependency, and unused here, as async
  tests run on pytest-asyncio â imports the `_pytest.python.CallSpec2` alias that pytest 9.2
  renamed, and pytest-asyncio 1.4.1 warns while `asyncio_default_fixture_loop_scope` is unset.
  The unused plugin is no longer loaded (`-p no:anyio`), and the fixture loop scope is now set
  explicitly to `function` â pytest-asyncio's announced future default, and already the scope of
  the suite's only async fixture. The warnings-as-errors gate itself is unchanged.
- The `anyio<4.14` development constraint is gone, replaced by a `unasyncd>=0.10.1` floor in the
  `codegen` group. The constraint existed because anyio's `Path.parent` rebuilds the instance as
  `type(self)(..., limiter=...)`, which unasyncd 0.8.1's `File` subclass rejects â so the fix
  belonged to unasyncd, not to a future anyio release (0.8.1 still crashes on anyio 4.15.1, while
  0.10.1 regenerates all 15 mirrored files cleanly). That floor pulls `rich>=13.6,<13.7`, which
  fastmcp cannot share, so `codegen` and the `mcp` extra are now declared conflicting â they are
  never installed together â and uv resolves each on its own. It also brings msgspec 0.21, whose
  wheels cover 3.10â3.14, retiring the old "run `make unasync` on Python <=3.12" restriction.

### Security

- Moved the locked dependency set off every release that carried an open advisory. Dependabot had
  not landed any of them: its uv update jobs fail on this repository (its github-actions jobs do
  not), and under the reproducibility cutoff in `[tool.uv]` no upgrade of these packages resolves
  to the patched release anyway, so there was no bump for it to open. Each package is lifted
  individually, as that cutoff's convention prescribes.
  - `brotli` 1.2.0 â 1.2.1: out-of-bounds write in the Brotli decoder, which this SDK runs on
    every response a server answers with `Content-Encoding: br`. The declared floor moved with it
    (`brotli>=1.2.1`), so a fresh install can no longer resolve the vulnerable release either.
  - `certifi` 2026.7.22 â 2026.10.23: the older bundle ships emSign root CAs whose intermediate
    CA keys were compromised.
  - `anyio` 4.13.0 â 4.14.2: `TLSStream` encoded host names with IDNA 2003, enabling certificate
    spoofing. See the constraint removal above for why the lock had been held below the fix.
  - `authlib` 1.7.2 â 1.9.1: empty JWS signatures accepted on JSON deserialization, and empty
    HMAC keys accepted at verification â either one allows signature forgery.
  - `mcp` 1.29.0 â 1.30.0, `fastmcp` 3.4.7 â 3.4.11, `opentelemetry-api` 1.44.0 â 1.45.1.
  - `dnspython` 2.8.0 â 2.9.0 (excessive CPU in `dns.name.from_wire_parser`) on Python 3.11+
    only; upstream's fix requires 3.11, so the 3.10 leg of the lock stays on 2.8.0.
- The lock governs this repo's CI and anyone running `uv sync --locked` from a checkout. Installing
  the published package resolves these transitively from PyPI, so end users already picked the
  patched releases up â except for `brotli`, whose declared floor admitted the vulnerable version
  until now and is the one piece of published metadata this changes.

## [4.4.0] - 2026-10-15

### Added

- `documents.list_references(id, *, type=..., limit=20, offset=0, fields=...)` â page through
  every bulletin related to `id` through a shared CVE via `GET /api/v4/search/references`.
  Returns a `ReferencesPage` (async: `AsyncReferencesPage`, both importable from `vulners`):
  iterating it fetches the following pages until the relation is exhausted; `total` and
  `total_by_type` describe the whole relation; ids of related documents that no longer exist are
  listed in `missing` instead of `data`.

### Documentation

- `documents.references()` and the `references=True` lookups are capped by the server at 1000
  related documents per id; when a list is cut, `/api/v3/search/id` answers `206 Partial
  Content` with the usual body. Both clients already treat 206 as success; this is now covered by
  tests, and the docstring points to `documents.list_references()` for the full relation.
- `metrics.epss` in audit results is documented as a one-element list holding the highest-EPSS
  CVE as a full record `{cve, epss, percentile, date}`, the same shape on every audit endpoint;
  per-CVE scores are in `cvelistMetrics` (or the advisory's `epss[]` on `sbom_audit`).

## [4.3.0] - 2026-08-18

### Added

- `audit.metadata(registry, name, version)` â look up a package's license and version-range
  metadata via `POST /api/v4/audit/metadata` (public on all plans). Returns a typed
  `PackageMetadata` with `name`, `version`, `range` and `license` (always a list). The SDK
  normalizes the two footguns callers previously handled by hand: `registry` is lower-cased, and
  for Maven the `name` is the `groupId:artifactId` coordinate (a `/` is converted to the required
  `:`). `PackageMetadata.found` distinguishes a package the registry does not know (empty `range`)
  from a known package with no recorded license (`found` true, `license == []`); API and network
  errors raise `VulnersError` rather than returning a silent empty result. Exposed on the MCP
  server as the `audit_metadata` tool, and importable as `from vulners import PackageMetadata`.

## [4.2.0] - 2026-08-18

Support for the Vulners v4 audit API updates.

### Added

- `audit.kb_audit(os_name, kb_list, *, os_version=..., fields=...)` now targets the new
  `/api/v4/audit/kb` endpoint and returns one finding per missing update: a result with
  `items` (each carrying the fixing package `fixedPackage` and the update `advisories`, which
  list the KBs they `supersedes`) plus `totalPackages`. The deprecated v3 endpoint (flat
  `kbLatest`/`kbMissed`/`cvelist`) is preserved as `audit.kb_audit_v3(os, kb_list)`.
- `audit.smart(..., fields=[...])` â project which fields each vulnerability carries (e.g.
  `metrics`, `exploitation`, `cvelist`, `cvelistMetrics`, `epss`); an unknown field is rejected
  by the server with `400`. Each result now also includes `fixedVersion`.
- `audit.software(..., cvelist_metrics=True)` and `audit.host(..., cvelist_metrics=True)` â
  enrich each finding with per-CVE `cvelist`/`cvelistMetrics`. Results carry the resolving
  `fixed_version`, and the applied projection is echoed in the `X-Vulners-Applied-Options`
  response header.
- `audit.linux_audit(..., fields=[...])` and `audit.library_audit(..., fields=[...])` â apply
  advisory enrichment options (`metrics`, `cvelistMetrics`); the result reports the
  `appliedOptions` that took effect and any `warnings` for unsupported ones.
- `audit.sbom_audit(..., cvelist_metrics=True)` â sent as a query option (the request body
  carries the uploaded file); the result carries `appliedOptions` and `warnings`.

### Changed

- **Breaking:** `audit.kb_audit` moved from the v3 endpoint to `/api/v4/audit/kb`. Its request
  now uses `os_name` (not `os`) and its response shape changed from a flat CVE list to
  per-update advisories (see Added). Callers that need the old flat shape should use the new
  `audit.kb_audit_v3`.

## [4.1.0] - 2026-08-17

### Added

- `archive.download_getsploit(path, *, connections=8, timeout=...)` â download the
  getsploit exploit database archive to disk over multiple parallel HTTP range
  connections, saturating the link while using constant memory, with an automatic
  fallback to a single stream when the storage does not offer ranges. The write is
  atomic and the raw archive (a single-member zip containing `getsploit.db`) is what
  lands on disk. The SDK-owned client transfers the ranges over a dedicated HTTP/1.1
  connection pool so each connection opens a real socket (HTTP/2 would multiplex them
  onto one, throttling throughput); with your own `http_client`, set `http2=False` for
  the same benefit. Legacy v3 endpoint.

### Changed

- `archive.download_collection(...)` now downloads over multiple parallel range
  connections (new `connections=8` argument) instead of a single stream, sharing the
  same engine as `download_getsploit`. It falls back to a single stream when the
  storage does not offer ranges; the output (the raw compressed archive) and the
  atomic-write behavior are unchanged.

### Documentation

- Every public client, resource and model method now carries a complete reference
  docstring (arguments, return values and errors), rendered on the documentation site
  at https://vulnersCom.github.io/api/ and in `api.md`.

## [4.0.1] - 2026-08-14

Maintenance release. The public API is unchanged from 4.0.0.

### Changed

- Raised the minimum supported versions of the runtime dependencies to the
  currently tested lines: pydantic >=2.13, typing-extensions >=4.16,
  typing-inspection >=0.4.4, h2 >=4.4, stream-unzip >=0.0.101, brotli >=1.2,
  zstandard >=0.25, isal >=1.8, ijson >=3.5. Upper bounds are unchanged. Installs
  pinned below these versions now resolve up to the new minimums.
- Reordered `None` to the end of type-union annotations (ruff 0.16 RUF036); no
  runtime effect.

### Internal

- Refreshed the development lockfile to the latest dependency versions, made the
  MCP test suite reproducible against the lockfile, bumped the pinned GitHub
  Actions (the Pages actions now run on Node 24), and enabled documentation
  auto-deploy to GitHub Pages.

## [4.0.0] - 2026-07-24

A ground-up modernization that keeps 100% backward compatibility with the v3 API.

### Added

- New sync and async clients, `Vulners` and `AsyncVulners`, with resource
  namespaces (`search`, `documents`, `audit`, `archive`, `misc`, `report`, `stix`,
  `subscriptions`, `subscriptions_email`, `webhooks`, `vscanner`), importable as
  `from vulners import Vulners, AsyncVulners`.
- Typed response models (bulletin family hierarchy), `SearchPage` pagination
  with auto-iteration bounded by the 10 000-document search window, and lazy
  streaming of the gzip/zip-compressed JSON-array archive downloads.
- A structured exception hierarchy (`VulnersError` â `APIError` â â¦) and
  `with_raw_response` / `with_streaming_response` accessors.
- `audit.smart()` â the Smart Audit endpoint (`POST /api/v4/audit/smart`).
- Subscription and webhook methods accept an optional `api_key` argument naming
  the *owner* of the subscription (sent in the body as `apiKey`), defaulting to
  the client's own key so existing calls stay byte-identical on the wire. A
  privileged key sent in the `X-Api-Key` header can pass a different owner key to
  manage that key's subscriptions â on the modern `webhooks` and
  `subscriptions_email` resources and on the legacy `WebhookApi` /
  `SubscriptionApi` compatibility layer.
- **HTTP/2 on by default.** `h2` is now a core dependency, so the SDK-owned
  transport negotiates HTTP/2 out of the box, multiplexing concurrent API calls
  over one connection. A new `http2` constructor argument (`Vulners` /
  `AsyncVulners`, default `True`) lets you force HTTP/1.1 with `http2=False` â
  preferable for a huge single-stream archive download, where HTTP/1.1 avoids
  h2's flow-control window overhead. Ignored when a custom `http_client` is
  supplied (set HTTP/2 on that client instead).
- **Faster, more modern transport by default, no build step.** A plain
  `pip install vulners` now bundles response compression (`brotli` + `zstandard`,
  so the client advertises `Accept-Encoding: gzip, deflate, br, zstd` and httpx
  decompresses transparently), ISA-L-accelerated gzip inflate (`isal`) on the
  archive hot path, multi-member gzip decoding (no longer truncated at the first
  member), and multi-member zip streaming (`stream-unzip`) â all as core
  dependencies with prebuilt wheels for CPython 3.10â3.14. The former `http2`,
  `stream-zip` extras are removed (their contents are now core); `mcp` and `otel`
  remain the only extras.
- Proxy configuration via the `proxy=` argument (a URL or `httpx.Proxy`), plus
  automatic support for the `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` environment
  variables (honouring `NO_PROXY`) when `trust_env` is set.
- License change to **MIT** for 4.0.0.

### Compatibility

- The entire v3 API (`VulnersApi`, `VScannerApi`, `vulners.base.*`,
  `vulners.vulners.*`, all import paths) is preserved unchanged. Existing code
  keeps working; new code should prefer the v4 clients.

## [3.2.0] - 2026-07-19

This is a bug-fix release that keeps the observable behavior of successful calls
unchanged; the changes below repair broken paths (crashes, hangs, resource
leaks, "garbage returned as success") and add small additive surfaces.

### Added

- Optional `max_response_bytes` constructor argument (default `None` = no limit,
  behavior unchanged). When set, both the raw response body and the output of
  gzip/zip decompression are bounded by it and a `VulnersApiError` is raised on
  overflow, so a decompression bomb or an unbounded response from a compromised
  upstream cannot exhaust memory. Left unset, large archive downloads (which can
  reach several gigabytes) keep working exactly as before.
- `vulners.__version__` is now re-exported from the package root.
- `__all__` on the package root pins the public surface to `VulnersApi`,
  `VScannerApi` and `VulnersApiError`.
- PEP 561 `py.typed` marker so type checkers read the inline annotations; note
  that strict-mode consumers may now surface real type errors that were
  previously hidden.
- `typing-extensions (>=4.12)` and `typing-inspection (>=0.4)` are declared as
  direct dependencies instead of being relied on transitively through pydantic.
- `VulnersApiError.retry_after` is populated from a `Retry-After` response header
  when present; the two-argument constructor stays valid.
- `VulnersApiError` now parses the server's problem description into `.message`
  and `.error_code` (and keeps the full redacted payload on `.data`) across the
  v3 (`error`/`errorCode`), v4 (`errors`/`detail`) and plain-text error shapes,
  without echoing the request `input` a validation item carries. `str(err)`
  shows the human-readable message.
- `VulnersDeprecationWarning` category and PEP 702-style `__deprecated__` runtime
  markers on deprecated methods.
- `VulnersApi` / `VScannerApi` now support `close()` and the context-manager
  protocol (`with VulnersApi(key) as api: ...`), which release the underlying
  httpx connection pool; the transport wrapper delegates `close()` to the inner
  transport so the pool is actually torn down.
- Package metadata now declares an SPDX `GPL-3.0-only` license and Homepage,
  Repository, Documentation and Changelog project URLs.

### Changed

- `import vulners` no longer flips the process-global `DeprecationWarning`
  filter. The SDK's own notices are shown via a filter scoped to
  `VulnersDeprecationWarning`, so a host application's `-W` / `PYTHONWARNINGS`
  policy for other libraries is preserved.
- Rate-limit buckets are now per-instance rather than shared at class level, so
  separate instances / API keys no longer couple their limits; N instances with
  the same key may now issue up to N times the request rate (the server remains
  authoritative through its rate-limit header).
- POST/PUT/PATCH request bodies are serialized with orjson; the bytes on the
  wire are unchanged.
- Package description no longer claims a non-existent command-line utility, and a
  stray "Version Control" classifier was removed.
- The ruff `target-version` is pinned to `py310` to match the declared python
  floor, so lint rules no longer allow 3.11-3.13-only syntax.
- Example scripts under `samples/` are task-oriented, live-tested scenarios that
  read the API key from the `VULNERS_API_KEY` environment variable, and each
  shows the direct `api_key="YOUR_API_KEY_HERE"` form as a comment alternative.
- VScanner object-model list wrappers are parametrized over their element type
  and the delegate methods carry return types. Annotation-only, no runtime
  change.
- `SubscriptionV4Api.update()` now documents that it is a full-replace operation:
  optional arguments left out are sent with SDK defaults and overwrite the
  subscription's current values (the server does not support a partial PUT).
  A true partial update belongs to the v4 client API.

### Security

- `VulnersApiError` now masks API-key material before it is stringified: a
  value under an `apiKey` / `X-Api-Key` field, or a server echo of the request
  that carried the key, is replaced with `[REDACTED]` in `str()` / `repr()`, so
  it can no longer leak into logs, APM or a crash reporter. An ordinary error
  payload carries no key, so its representation is unchanged.
- The `X-Api-Key` header is registered with httpx's sensitive-header set, so it
  renders as `[secure]` in `repr(headers)` and DEBUG/event-hook logs instead of
  showing the key in clear text. The on-wire header and every value accessor are
  unchanged.
- The `X-Api-Key` header is now stripped from any redirect hop that leaves the
  configured `server_url` origin. `follow_redirects=True` is unchanged, but an
  open redirect to a third-party host no longer receives the API key (httpx
  only strips `Authorization`); a plain http->https upgrade of the same host
  keeps the key.
- The API key is now also scrubbed from the request body and query on a
  cross-origin redirect, not just the header. An `add_api_key` endpoint injects
  the key into the JSON/form body (or the GET query), which a 307/308 preserves
  across the hop; the credential is now removed from the outgoing cross-origin
  request. Same-origin requests are untouched and stay byte-identical.
- A cross-origin redirect whose target is a private or internal IP literal
  (`127.0.0.0/8`, `::1`, `10/8`, `172.16/12`, `192.168/16`, `169.254.0.0/16`
  link-local incl. the cloud metadata endpoint, `0.0.0.0`, and other
  reserved/multicast ranges) is now refused instead of followed, so a
  server- or MITM-controlled `Location` cannot turn the client into an SSRF
  probe. `follow_redirects=True` is unchanged and any public host (e.g. a
  `storage.googleapis.com` archive redirect) still works; an on-prem private-IP
  `server_url` is same-origin and unaffected.
- `VScannerApi.get_image_binary` now rejects a server `image_uri` whose
  normalized path escapes `/vscanner/screen/`, closing a path-traversal that
  could retarget the authenticated GET at another endpoint on the same host;
  the request bytes for a legitimate uri are unchanged.
- The `image_uri` decode-to-fixed-point loop in `VScannerApi.get_image_binary`
  is now capped at a fixed number of passes, so a server-supplied uri with
  deeply nested percent-encoding can no longer force an O(n^2) amount of
  decoding work. A legitimate uri settles in one or two passes and is
  unaffected.
- An opt-in `max_response_bytes` limit (see Added) closes a decompression-bomb
  and an unbounded-response-buffering vector as a defense-in-depth knob; it is
  off by default so byte-for-byte behavior is unchanged.
- CI now pins the third-party GitHub Actions (`actions/checkout`,
  `actions/setup-python`) to full commit SHAs instead of mutable major tags, so
  a moved tag on a compromised upstream cannot inject code into the runner.
- File uploads (e.g. `audit.sbom_audit`) now validate the opened file
  descriptor with `fstat` and reject a non-regular target (device / FIFO /
  directory), closing the TOCTOU window between the pydantic `FilePath` check
  and the actual `open()`. A regular file (including a symlink to one) is
  uploaded exactly as before.
- The API key is no longer duplicated into the query string of the
  `SubscriptionApi.list` and `WebhookApi.list` GET requests, where it could leak
  into access logs, proxies and APM; these endpoints authenticate header-only
  via `X-Api-Key` (CWE-598). `WebhookApi.read` still sends the key in the query
  because the server requires it there.

### Fixed

- `search_bulletins` (and `search_exploits`) with `offset >= 10000` now raises a
  clear `ValueError` (the backend caps the search window at 10000 documents),
  instead of a confusing pydantic `ValidationError` about a `size` field the
  caller never passed. Use the archive API to retrieve more.
- The audit / subscription bulletin-field enums gained server-confirmed values
  (`cvss`, `bulletinFamily`, `lastseen`) and now accept any string via a
  `| str` union, so a legal server field name (e.g. `cvss3`) no longer trips a
  client-side `ValidationError`; known values are byte-identical on the wire.
- The `retry_count` constructor argument is now documented honestly: it only
  retries connection failures (ConnectError / ConnectTimeout), not HTTP error
  responses (429, 5xx) or read timeouts, and it is not applied at all when a
  proxy is configured on httpx 0.28.
- `SubscriptionV4Api.get` now sends the `subscription_id` query parameter the
  server requires instead of `id` (which returned 400, leaving the method dead).
  It accepts either `id` or `subscription_id` for convenience â `get("...")`,
  `get(id=...)` and `get(subscription_id=...)` are equivalent.
- `import vulners` no longer raises `PackageNotFoundError` when the distribution
  metadata is absent (checkout / PYTHONPATH / vendored / frozen); the version
  falls back to `"unknown"`.
- HTTP >= 400 responses that carry a `{"data": ...}` body are no longer returned
  as a successful result; they raise `VulnersApiError` (whose `.message` /
  `.error_code` expose the server's problem description).
- Response handling dispatches on the media-type only, tolerating a
  charset/parameter suffix, a missing `content-type` header and case
  differences, and it checks the status for every content-type.
- HTML/plain gateway error pages (502/503/504) are wrapped in `VulnersApiError`
  instead of leaking a raw `orjson.JSONDecodeError`.
- Empty (EOCD-only) ZIP archives raise the existing `RuntimeError` instead of an
  `IndexError`, and the extracted file object is closed.
- Upload file handles are closed on every path, including errors during a partial
  open or the request itself.
- Path-parameter values are percent-quoted when substituted into the URL so a
  stray `/` (or `?` / `#`) can no longer retarget the request; canonical UUID
  values are unchanged on the wire.
- `RateLimitBucket` no longer hangs forever on a server limit below 60 req/min,
  and zero / negative / non-finite rate headers are ignored instead of crashing
  or freezing the bucket.
- `RateLimitBucket` uses a monotonic clock and is synchronized with a lock (slept
  outside the lock), so a backward clock step or concurrent access can no longer
  freeze it or over-issue tokens.
- `inspect.signature` of a bound endpoint method keeps its first wire parameter
  instead of dropping it as `self`.
- `typing.get_type_hints()` on generated endpoint methods no longer raises
  `NameError`; generated code is compiled with an explicit future flag.
- Endpoint generation no longer depends on `sys._getframe`, so import works on
  interpreters without it.
- `FieldInfo` is selected from `Annotated` metadata without blind indexing,
  fixing import-time crashes on otherwise-valid annotations.
- Deprecation warnings are attributed to the caller's call site via
  `stacklevel`, and a deprecated shim delegating to a deprecated endpoint now
  warns exactly once.

## [3.1.11] - 2026-06-12

### Added

- `audit.cve_batch_audit` API for batch CVE auditing.

## [3.1.10] - 2026-05-18

### Added

- `audit.library` API.

## [3.1.9] - 2026-04-25

### Added

- `audit.cve_audit` API.

### Removed

- `MiscApi.get_ai_score` and the `VulnersApi.get_ai_score` flat alias were
  removed (breaking change).

## [3.1.8] - 2026-03-17

Maintenance release.

## [3.1.7] - 2026-02-26

### Added

- Optional `size` parameter for `search_cpe`.

## [3.1.6] - 2026-02-07

### Added

- `audit.sbom_audit` API.

## [3.1.5] - 2026-01-13

### Changed

- Updated the default request timeout.

## [3.1.4] - 2025-12-28

### Added

- STIX endpoint (`VulnersApi.stix`).

## [3.1.3] - 2025-12-10

### Added

- `references` argument for `get_multiple_bulletins`.

## [3.1.2] - 2025-11-11

### Fixed

- Linux audit request handling.

## [3.1.1] - 2025-09-12

Maintenance release.

## [3.1.0] - 2025-08-10

### Added

- `audit.linux_audit` API.

### Deprecated

- `os_audit` in favor of `audit.linux_audit`.

## [3.0.0] - 2025-05-11

### Changed

- Initial v3 release: the client was rewritten around a declarative endpoint
  generator with pydantic request models, httpx transport and per-endpoint rate
  limiting. Legacy flat methods are retained as deprecated shims.
