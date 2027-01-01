# Artex-veritas — Master Implementation Blueprint: Self-Hardening, Native End-to-End Audit Orchestrator & Authorized Live-Domain Posture Auditing

> **Repository:** `https://github.com/Basrahtop/Artex-veritas` (Public, GNU AGPL-3.0; `upstream` remote preserved at `markmini1234/ARTEX-Ultra`)  
> **Baseline Commit:** `main` @ `11d584a` (PR #1, PR #11, PR #12 merged and passing all tests)  
> **Companion Benchmark Data:** [`docs/benchmarks/BENCHMARK_REPORT.md`](../benchmarks/BENCHMARK_REPORT.md) and [`docs/benchmarks/cross_repo_4model_benchmark_data.json`](../benchmarks/cross_repo_4model_benchmark_data.json)  
> **Audience:** Any AI coding agent or engineer continuing development with zero prior chat history.

---

## 1. Mission & Non-Negotiable Engineering Rules

**Artex-veritas** is an enterprise-grade, **strictly defensive and auditing** security platform combining:
1. **Source-code security auditing** (`analysis/*`, `server/analysis_*.go`, `web/src/app/(main)/function/analysis/`), and
2. **Authorized live-target defensive posture auditing** (preserving ARTEX's `guard/`, `intercept/`, `traffic/`, `detections/`, `evidence/`, and `agent/`).

### Mandatory Rules (Enforce on Every Single Commit & PR)
1. **Strictly Defensive & Auditing Scope Only:** Never build offensive exploit generators, guardrail bypasses, credential-stuffing tools, or unauthorized attack modules. All witness tests must be strictly defensive unit/integration tests asserting expected security invariants inside isolated local sandboxes/worktrees.
2. **Phased & Sprint-Based Commits (`phased-sprint-commits`):**
   - Never bundle large multi-feature work into 1–2 giant commits.
   - Complete **one sprint at a time**, run full verification (`go test ./...`, `go vet ./...`, and `npm --prefix web run build` when touching `web/`), confirm `git status` is clean, and **commit the sprint before starting the next sprint**.
   - Never squash sprint commits unless explicitly asked by the user.
3. **English-Only & Plain-English PR Descriptions (`english-plain-pr-standards`):**
   - All new code comments, docs, commit messages, PR titles, and PR bodies must be written in **English**.
   - Every PR description must explain in plain, everyday English: **What Changed**, **Why We Made This Change**, **How This Work Is Organized (Phase → Sprint Review Guide)**, **How It Was Tested**, and **Compatibility & Safety Notes**.
4. **100% Repo-Agnostic Architecture:** Never hardcode any single repository name, framework, or file path inside `analysis/*` or `server/*`. Every module must auto-detect Go, JS/TS (`pnpm`/`npm`/`yarn` monorepo & single-pkg), Python, Rust, and Java repositories cleanly.
5. **Protected Target Branch Safety:** Target repositories audited or verified by Artex-veritas must **never** have their working tree or protected branches mutated; all patches and witnesses run in isolated detached Git worktrees, and approved patches export only to newly created `audit/...` branches.
6. **Confidentiality on Public GitHub:** `Basrahtop/Artex-veritas` is a **PUBLIC** repository. Never commit private repository names, private client file paths, private findings, or API keys/tokens.

---

## 2. Verified Current State of `Basrahtop/Artex-veritas` (`main @ 11d584a`)

### 2.1 Existing Enterprise Modules Already Merged & Passing
- **`analysis/sast/`** — Static analyzer discovery/runners (Semgrep, CodeQL, Gosec, Bandit, Cppcheck, Clang-Tidy, Trivy) + path-jailed code slicer (`SliceCodeContext`).
- **`analysis/binforensics/`** — Read-only static ELF/PE/Mach-O header/hardening/entropy/IOC triage (no binary execution).
- **`analysis/patch/`** — Isolated detached Git worktree patch verification (`VerifyPatch`, with Linux `pnpm 11` `ENOEXEC` shim fallback via explicit argv `sh <resolvedBin> <args...>`) + safe new-branch patch export (`ApplyPatchToNewBranch`).
- **`analysis/intelqa/`** — Citation-grounded threat-intel chunking, IOC extraction, and timeline synthesis.
- **`analysis/compliance/`** — Monorepo CycloneDX 1.5 SBOM walker (`GenerateCycloneDX`) + OWASP ASVS v4.0.3 & CWE Top 25 posture scorer / release gate (`EvaluatePosture`, excludes `DISMISSED_MITIGATED` and `VERIFIED_FIXED` findings).
- **`analysis/proof/`** — Tamper-evident Audit Execution Proof generator (`BuildExecutionProof`, `VerifyProofDigest`) with on-disk grounding verification and Witness True-Positive % reporting.
- **`analysis/cache/`** — Repo-agnostic Incremental Content-Hash Audit Cache (`incremental` mode = 0 LLM calls on unchanged files; `benchmark` mode = isolated `benchmark:trial:1..3` namespaces, hard-capped at 3 trials, with mean/stddev/min/max aggregator).
- **`analysis/witness/`** — Repo-agnostic Safe Defensive Witness Verification Engine (`RunWitness`: Red → Green execution inside isolated detached Git worktrees, secrets stripped, deterministic verdicts `CONFIRMED`, `DISMISSED_MITIGATED`, `VERIFIED_FIXED`, `PATCH_INEFFECTIVE`, `NEEDS_REVIEW`, canonical `witness_sha256`).
- **`server/llm_presets.go`** — Verified 2027 model presets with pricing metadata (`gemini-helium`, `gemini-4-neon`, `deepseek-flash`, `deepseek-v4-pro`, `anthropic/claude-sonnet-5.6`, `anthropic/claude-opus-5.6`, `openai/gpt-6.2-sol`, `openai/gpt-6.3-astra`).
- **`db/schema.sql` & `db/analysis.go`** — Additive tables including `audit_file_cache`, `audit_benchmark_runs`, and `audit_witness_runs`.
- **`server/analysis_api.go` & `server/analysis_tools.go`** — RBAC REST endpoints and 22 host tools.
- **`web/src/app/(main)/function/analysis/page.tsx`** — Next.js Analysis Console UI.

### 2.2 Standard Build & Test Verification Commands
Run these from `/home/antigravity/Basrahtop/ARTEX-Ultra` (or your cloned repo root):
```bash
go vet ./...
go test ./analysis/... ./server/... ./db/... ./guard/... ./security/... ./selfupdate/...
npm --prefix web run build
go build -tags embedui -o /tmp/artex-veritas ./cmd/artex
```

### 2.3 Exact Gap Identified by Wave 1 Cross-Repo Benchmarks
Wave 1 proved that the building blocks (`analysis/*`) work cleanly across both TypeScript/`pnpm` monorepos (25/25 Vitest witnesses confirmed) and Go platforms (20/20 Go witnesses confirmed), **but**:
1. **Self-audit uncovered 20 confirmed Critical & High security vulnerabilities inside Artex-veritas itself** (plus 3 unanimous 4/4 DB/Web Highs and 28 `web/` npm advisories) that must be hardened before public production use or live-domain auditing.
2. **End-to-end orchestration is NOT yet native Go code:** File discovery/sharding, remote Git repo intake, multi-model fan-out, cross-model deduplication/clustering, and automated 100%-finding witness test synthesis were run via external benchmark scripts rather than a single native Go orchestrator (`POST /api/analysis/orchestrate` + `cmd/artex-audit` + UI button).
3. **100% repo coverage & 100% witness coverage are required:** Wave 1 audited 133/448 files in `Artex-veritas` and witnessed 20/89 clusters. The native orchestrator must audit **100% of non-test files** automatically (with incremental caching) and attempt defensive witness verification on **100% of deduplicated findings** by default.

---

## 3. Execution Order (Recommended Sequencing)

Execute in this order — **separate Pull Requests per Track**, with **one commit per Sprint** inside each PR:

1. **Track A (PR #13): Security Hardening of Artex-veritas** (4 Sprints) — Fix all 20 Go-witness-confirmed Critical & High bugs + 3 unanimous 4/4 DB/Web Highs + `web/` npm critical/high advisories, proving every Go fix via Red → Green unit tests.
2. **Track B (PR #14): Native End-to-End Go Audit Orchestrator** (6 Sprints across 3 Phases) — Build native remote/local Git intake, 100%-file auto-sharding wired to `analysis/cache`, native multi-model fan-out, native cross-model deduplication/clustering, automated 100%-finding Defensive Witness synthesizer loop, unified API/CLI/UI, and automatic signed Execution Proof + ASVS report generation.
3. **Track B Verification Run:** Use **Artex-veritas's own new native orchestrator (`artex-audit`)** to audit **100% of all 448 non-test files** in `Basrahtop/Artex-veritas` (including the 315 previously unaudited files in `agent/`, `detections/`, `llm/`, `mcp/`, `skills/`, and UI) and run automated witness verification across **100% of findings**, updating `docs/benchmarks/`.
4. **Track C (PR #15): Authorized Live-Domain Defensive Posture Engine** (2 Sprints) — Add strictly defensive external posture auditing (TLS/headers/CORS/cookies/DNS/SPF/DMARC/CAA/passive exposure) gated by explicit scope authorization and time windows.

---

## 4. Track A — Security Hardening of Artex-veritas (4 Sprints)

> **Branch:** `fix/self-audit-security-hardening` (from `main`)  
> **Reference Data:** Every cluster ID below maps directly to [`docs/benchmarks/cross_repo_4model_benchmark_data.json`](../benchmarks/cross_repo_4model_benchmark_data.json).  
> **Verification Rule:** For every fixed Go finding, add a permanent regression unit test (`*_test.go`) that reproduces the confirmed witness failure before the fix and passes cleanly after the fix.

### Track A · Sprint 1 — Harden `analysis/*` Engine Boundaries (8 Confirmed Findings)
Commit message: `fix(analysis): Phase 1 Sprint 1 - harden patch validator, witness/SBOM/SAST symlink containment, git hooks, Mach-O bounds, and JSON nesting`

| Cluster | Severity | Target File & Lines | Concrete Defensive Fix Required |
|---|---|---|---|
| **V2-07** | CRIT (3/4) | `analysis/patch/patch.go:144-171, 604-614` | Reject C-quoted diff filenames (`"..."` / octal escapes), reject Git extended headers (`rename from`/`rename to`/`copy from`/`copy to`/`GIT binary patch`), reject symlink file modes (`120000`), and **remove `--unsafe-paths`** from `git apply`. Validate every touched path canonically inside worktree root. |
| **V2-08** | HIGH (3/4) | `analysis/patch/patch.go:195-267` | Require `argv[0]` in `ValidateTestCommand` to be a **bare allowlisted executable name** (forbid any `/` or `\` path separator in `argv[0]` — resolve solely via `exec.LookPath` on trusted `PATH`). For `go`, strictly require subcommand `test` and forbid `-exec`, `-toolexec`, `-overlay`, `-modfile`. Restrict `cargo`, `make`, `mvn`, `gradle`, `dotnet` to explicit test subcommands/flags only. |
| **V2-15** | HIGH (3/4) | `analysis/witness/witness.go:303-310` | Before creating/writing the witness test file inside the worktree, verify every parent directory component and the final path via `os.Lstat` + `filepath.EvalSymlinks` to reject symlinks escaping the worktree root (and refuse overwriting symlink targets). Also avoid symlinking mutable host `node_modules`/`dist` where writes could escape (`V2-09` defense-in-depth: mount read-only or refuse write-through). |
| **V2-14** | HIGH (3/4) | `analysis/sast/slice.go:189-220` | In `findCallers` / `SliceCodeContext`, skip symlink directory entries (`d.Type()&fs.ModeSymlink != 0`) and confirm `filepath.EvalSymlinks` resolves strictly under canonical `repoRoot` before reading any file. |
| **V2-03** | HIGH (2/4) | `analysis/compliance/sbom.go:212-255` | Skip symlinks during manifest discovery in `GenerateCycloneDX`, verify canonical resolved path stays inside `repoRoot`, and cap per-manifest read size (e.g., 16 MiB via `io.LimitReader`). |
| **V2-06** | HIGH (2/4) | `analysis/patch/branch.go:181-263` (and `analysis/proof/proof.go:447-462` `V2-11`) | Pass `-c core.hooksPath=/dev/null -c core.fsmonitor=false -c protocol.file.allow=never -c filter.lfs.smudge= -c filter.lfs.clean=` on **all** `git` invocations (`branch.go`, `patch.go`, `witness.go`, `proof.go`) and run with a scrubbed minimal environment (`PATH`, `HOME`, `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`). |
| **V2-01** | HIGH (3/4) | `analysis/binforensics/inspect.go:294-326, 619-621` | Fix `uint64` overflow in BOTH `inspectELF` and `inspectMachO`: check `off <= uint64(len(raw)) && size <= uint64(len(raw))-off` (subtraction form cannot overflow!). Add regression unit test with crafted Mach-O 64-bit section (`Offset=64, Size=0xFFFFFFFFFFFFFFC0`). |
| **V2-04** | HIGH (1/4) | `analysis/intelqa/chunker.go:157-166` | Cap JSON nesting depth (e.g., max depth 32) and total output byte budget in `normalizeContent` so crafted nested JSON cannot cause quadratic/exponential memory amplification (currently 6 KB → 18 MB). |

Also clean up `V2-02` (`analysis/cache/cache.go:683-698`: use `os.CreateTemp` in target dir instead of fixed `.tmp` suffix) and `V2-13` (`analysis/sast/runners.go:402-409`: use `os.MkdirTemp` with `0700` instead of predictable `/tmp` SARIF path).

---

### Track A · Sprint 2 — Harden Server RBAC, Path Jails, SSRF & Command Templates (8 Confirmed Findings)
Commit message: `fix(server): Phase 1 Sprint 2 - enforce allowlist RBAC, EvalSymlinks workspace/analysis jails, SSRF guards, and single-pass template rendering`

| Cluster | Severity | Target File & Lines | Concrete Defensive Fix Required |
|---|---|---|---|
| **V3-04** | CRIT (4/4) | `server/analysis_tools.go:102-111` | Reject arbitrary absolute host paths in `resolveAnalysisPath`. Confine every path strictly inside the active workspace/allowed analysis root using `filepath.EvalSymlinks` (resolving nearest existing ancestor for not-yet-created files) + `filepath.Rel` check (`!strings.HasPrefix(rel, "..")`). |
| **V3-09** | CRIT (4/4) | `server/rbac.go:77-109` | Replace the denylist RBAC logic with an explicit **allowlist** per role. Restrict `/api/update/*`, `/api/settings*`, `/api/mcp*`, `/api/custom-tools*`, `/api/skills*`, `/api/llm*`, `/api/analysis/witness`, and evidence deletion to `admin` only. `operator` must only access explicitly allowlisted operational routes. |
| **V3-11** | HIGH (1/4) | `server/rbac.go:189-270` | Prevent a delegated `admin` from resetting passwords, demoting, disabling, or deleting another `admin` (require super-admin / self-action rules, and reject removing the last active admin). |
| **V3-02** | CRIT (1/4) | `server/analysis_api.go:1267-1276` & `server/analysis_tools.go:855-864` | Require `admin` role for `POST /api/analysis/witness`, require explicit opt-in config flag (`ARTEX_ALLOW_WITNESS_EXEC=true` or sandboxed execution via `security/sandbox`), forbid host-unconfined execution when sandbox is unavailable in multi-user mode, and bind witness auto-triage strictly to the matching finding ID (`V3-03`). |
| **V3-12** | CRIT (4/4) | `server/server.go:1574-1638` & `server/server_mgmt.go:2049-2151` (plus `V4-07` `server/sync_scopesentry.go:161-182`) | **Never** attach a stored API key when the request supplies a different `base_url` (or `url`) than the saved profile's origin (`scheme + host + port`). Additionally apply an SSRF-safe `net.Dialer` blocking loopback, link-local (`169.254.0.0/16`), RFC1918 private ranges, and IPv6 ULA/loopback unless explicitly allowlisted for local gateways (`Ollama`/`vLLM`). |
| **V4-04** | CRIT (3/4) | `server/customtool.go:518-524` | Replace sequential `strings.ReplaceAll` placeholder loop with a **single-pass scanner/regex replacement (`ReplaceAllStringFunc`)** so values injected for placeholder A can never be re-interpreted as `{{placeholderB}}` tokens. |
| **V4-03** | HIGH (4/4) | `server/customtool.go:441-498` | Route custom HTTP tools through the platform egress allowlist & SSRF-safe dialer (blocking loopback/private/link-local IPs by default), disable unsafe redirects, and **fail closed** if egress proxy configuration is invalid. |
| **V4-09** | HIGH (4/4) | `server/workspace.go:44-53` | Harden `workspaceSafePath` with `filepath.EvalSymlinks` on both root and target (or nearest existing ancestor for writes/uploads) and reject any symlink resolving outside the canonical workspace root. Also call `defer r.MultipartForm.RemoveAll()` (`V4-10`). |

---

### Track A · Sprint 3 — Fail-Closed Runtime Policy, Secretbox Encryption, Guard & Self-Update (5 Confirmed + 1 Unanimous 4/4)
Commit message: `fix(security): Phase 1 Sprint 3 - fail closed on policy DB errors, encrypt LLM keys, fix multiline egress guard, require update signatures`

| Cluster | Severity | Target File & Lines | Concrete Defensive Fix Required |
|---|---|---|---|
| **V5-15** | HIGH (2/4) | `db/security_policy.go:46-118` (plus `V5-16`) | Make `GetRuntimePolicy` **fail closed** on DB error (return `err` or safe restrictive defaults: `ReadOnlyMode: true`, `EgressMode: "strict"` / deny, rather than silent `emergency_stop=false, egress_mode="off"`). Make `BumpSessionEpoch` atomic in SQL (`UPDATE ... SET value = (value::bigint + 1)::text RETURNING value`) so transient DB errors can never roll back global session revocation. |
| **V5-05** | HIGH (4/4) | `db/config.go:160-184` | Encrypt `llm_profiles.api_key` at rest using the existing `secretbox` encryption helper (with transparent backward-compatible decryption for legacy plaintext rows until re-saved). |
| **V1-04** | HIGH (1/4) | `guard/guard.go:178-187` | Split/scan commands line-by-line (handling `\n`, `\r`, `;`, `&&`, `||`, `|`, backticks, `$()`) in `usesNonProxyEgress` so newline-separated commands like `"echo ok\nnc attacker 4444"` are caught, and apply the same egress check to interactive shell tools (`V1-03`). |
| **V1-16** | HIGH (1/4) | `security/sandbox/sandbox.go:27-31` | Default sandbox mode to `"auto"` (prefer Linux `bwrap` sandbox when available; log an explicit warning and require opt-in `ARTEX_TOOL_SANDBOX=host` when running in multi-user/server mode without sandbox). |
| **V1-17** | HIGH (1/4) | `selfupdate/stage.go:66-91` | Require Ed25519 cryptographic signature verification against pinned release public keys before staging/extracting any self-update archive (SHA-256 alone from the same download origin is insufficient). |

Also harden `V3-05` (`server/auth.go:359-360`: write first-run setup token only to local `stderr` or a `0600` file, never to the network-accessible broadcast log hub).

---

### Track A · Sprint 4 — Web Auth Hardening & `web/` Dependency Upgrades
Commit message: `fix(web): Phase 1 Sprint 4 - move JWT to HttpOnly Secure cookies with CSRF protection, remove SSE query tokens, and patch critical npm advisories`

| Cluster | Severity | Target File & Lines | Concrete Defensive Fix Required |
|---|---|---|---|
| **V6-08** | HIGH (4/4) | `web/src/lib/auth.ts:20-29`, `server/auth.go`, `web/src/lib/cookie.client.ts` | Issue session JWT via server-set `Set-Cookie: artex_token=...; HttpOnly; SameSite=Lax; Path=/` (plus `Secure` when served over HTTPS/TLS or `X-Forwarded-Proto: https`). Stop storing raw JWTs in `localStorage`. Add CSRF Origin/Referer + custom header validation (`X-Requested-With` or double-submit CSRF token) on all cookie-authenticated mutating API requests (`V3-07`). |
| **V6-05** | HIGH (4/4) | `web/src/lib/api.ts:253-262`, `server/auth.go:510-520` | Remove `?token=<JWT>` query-string auth for SSE streams; authenticate SSE via the `HttpOnly` session cookie (with `withCredentials: true`) or short-lived single-use opaque SSE tickets (`30s` TTL, bound to user + route). Disable `?token=` acceptance on normal API routes (`V3-06`). |
| **Supply Chain** | 4 CRIT / 15 HIGH | `web/package.json`, `web/package-lock.json` | Upgrade vulnerable dependencies reported by `npm --prefix web audit` to eliminate all 4 Critical and 15 High advisories (verify `npm --prefix web run build` produces all static pages cleanly). |

---

## 5. Track B — Native End-to-End Go Audit Orchestrator (6 Sprints · 3 Phases)

> **Branch:** `feat/native-end-to-end-audit-orchestrator` (from updated `main` after Track A merges)  
> **Goal:** Eliminate all external Python benchmark/audit/clustering/witness scripts. A user connects ANY local or remote Git repository via CLI, REST API, or Web UI and gets:
> **Repo Intake → 100% Non-Test File Discovery & Incremental Cache → Auto-Sharding → Multi-Model LLM Audit → Deterministic Deduplication/Clustering → Automated 100%-Finding Defensive Witness Verification → Signed Execution Proof + OWASP ASVS Posture.**

### Phase B1 — Repository Intake & 100%-File Auto-Sharding

#### Sprint 1: `analysis/intake` — Remote Git URL & Local Repository Intake
- **Package:** `analysis/intake/intake.go` + `analysis/intake/intake_test.go`
- **Capabilities:**
  - Accepts `SourceSpec`: either `LocalPath` (validated via `EvalSymlinks` against configured workspace root) OR `GitURL` (`https://` or `ssh://` — reject `file://`, `ext::`, and loopback/private SSRF hosts!) + optional `Ref` (branch/tag/commit validated strictly via allowlist regex `^[A-Za-z0-9._/-]+$`, no leading `-`).
  - Optional auth via env-backed credential helper / GitHub token (never embedded in git URLs or logged).
  - Performs shallow clone/fetch (`git clone --depth 1 --single-branch`) into a managed workspace `<workDir>/repos/<repo_slug>` using hardened Git flags (`-c core.hooksPath=/dev/null -c core.fsmonitor=false -c protocol.file.allow=never`).
  - Returns canonical `RepoSnapshot{RepoDir, RepoSlug, CommitSHA, Branch, DefaultBranch, SourceType}`.
- **Commit:** `feat(intake): Phase 1 Sprint 1 - add hardened local and remote Git repository intake`

#### Sprint 2: `analysis/shard` — 100%-File Auto-Discovery, Incremental Cache Integration & Token-Budgeted Auto-Sharding
- **Package:** `analysis/shard/shard.go` + `analysis/shard/shard_test.go`
- **Capabilities:**
  - Walks **100% of non-test source files** in `repoDir`, skipping symlinks escaping root, `.git`, `node_modules`, `vendor`, `dist`, `.next`, `out`, `build`, `target`, `__pycache__`, lockfiles, generated minified bundles (`*.min.js`), binary files, and test files (`*_test.go`, `*.test.*`, `*.spec.*`, `test_*.py`).
  - Integrates directly with **`analysis/cache.PlanDeltaAudit`**:
    - In `incremental` mode: files whose SHA-256 content hash matches the cached `(model, effort, prompt_version)` entry are **skipped (0 LLM calls)** and their cached findings are reused automatically!
    - In `benchmark` mode: uses isolated `benchmark:trial:1..3` namespaces (hard-capped at 3 trials) so benchmark runs never pollute production incremental caches.
  - Groups dirty files automatically by top-level architectural directory (e.g., `server/`, `db/`, `analysis/`, `apps/api/`, `web/src/`) and packs them into deterministic batches under `MaxCharsPerBatch` (default `380_000` chars ≈ `~95K` tokens, configurable), splitting oversized single directories across numbered sub-shards (`server#1`, `server#2`) so **ZERO files are ever silently dropped**.
  - Guarantees every line is prefixed `L<n>: ` with exact byte/line counts returned in `ShardPlan`.
- **Commit:** `feat(shard): Phase 1 Sprint 2 - add 100%-file auto-sharding integrated with incremental audit cache`

---

### Phase B2 — Multi-Model Fan-Out, Native Clustering & Automated 100%-Finding Witness Loop

#### Sprint 3: `analysis/orchestrator` — Native Go Multi-Model Audit Runner & Checkpointer
- **Package:** `analysis/orchestrator/runner.go`, `analysis/orchestrator/llm_client.go`, `analysis/orchestrator/runner_test.go`
- **Capabilities:**
  - Native Go OpenAI-compatible HTTP client supporting Google Gemini (`generativelanguage.googleapis.com/v1beta/openai/chat/completions`), DeepSeek (`api.deepseek.com/v1/chat/completions`), OpenRouter (`openrouter.ai/api/v1/chat/completions`), and local gateways (`vLLM`/`LiteLLM`/`Ollama`) using exact pricing and defaults from `server/llm_presets.go`.
  - Sets `max_tokens: 65536`, `response_format: {"type": "json_object"}`, model-specific `reasoning_effort` (`medium` for `gemini-4-neon`, `high` for `gemini-helium`/`deepseek-flash`/`deepseek-v4-pro`).
  - Runs models concurrently (bounded worker pool, configurable concurrency) with **per-shard checkpointing** so interrupted runs resume cleanly with zero wasted spend.
  - **Transparent provider-refusal telemetry:** If a provider returns `finish_reason` containing `content_filter` or `PROHIBITED_CONTENT`, record `Status: "provider_filtered"`, `CostUSD: 0`, and surface it clearly in the run report & Execution Proof (never retry-loop or attempt filter evasion).
  - Runs immediate **on-disk grounding verification** on every returned finding (checks file exists, line range valid, and verbatim `code_evidence` snippet matches file content) and writes verified per-file findings back to `analysis/cache`.
- **Commit:** `feat(orchestrator): Phase 2 Sprint 3 - add native Go multi-model audit fan-out, grounding, and checkpointing`

#### Sprint 4: `analysis/dedup` — Deterministic Cross-Model Deduplication & Consensus Clustering
- **Package:** `analysis/dedup/dedup.go` + `analysis/dedup/dedup_test.go`
- **Capabilities:**
  - Pure deterministic Go clustering algorithm across findings from `1..N` models:
    1. Canonicalizes `file_path` (slash-normalized relative path) and extracts CWE family / vulnerability class.
    2. Clusters findings that share the same file + overlapping or nearby line windows (within ±25 lines) AND matching CWE or high title/root-cause token similarity (Jaccard ≥ 0.35), plus cross-file companion merging when both findings cite the exact same symbol/route.
    3. Computes for every cluster: `ClusterID`, canonical `Severity` (highest confirmed severity across member models), `ModelsFound []string`, `ConsensusCount int`, `IsUnanimous bool`, `IsExclusive bool`, `ExclusiveModel string`, `GroundedSnippet bool`.
    4. Produces exact `ConsensusMatrix`: total raw, total unique, `N/N` unanimous, `(N-1)/N` strong consensus, per-model recall %, per-model exclusive counts by severity, per-model missed counts by severity, and exact cost per unique cluster (both full-repo and apples-to-apples non-filtered shard overlap!).
- **Commit:** `feat(dedup): Phase 2 Sprint 4 - add deterministic cross-model finding deduplication and consensus clustering`

#### Sprint 5: `analysis/witness/synthesizer.go` — Automated 100%-Finding Defensive Witness Verification Loop
- **File:** `analysis/witness/synthesizer.go` + `analysis/witness/synthesizer_test.go`
- **Capabilities:**
  - Iterates over **100% of deduplicated clusters** (configurable filter only if the user explicitly opts into severity-only mode; default = **ALL findings**).
  - First runs a deterministic **testability pre-classifier**:
    - Detects ecosystem (`go`, `pnpm-monorepo`, `npm`, `yarn`, `python`, `rust`, `maven`, `gradle`) via `DetectTestRunner`.
    - Determines whether the target file can be verified with a pure isolated unit/integration test vs. requiring an unavailable live external dependency (e.g., live PostgreSQL server or live browser when no test DB/harness is configured). If an external runtime is genuinely unavailable, marks verdict explicitly as **`UNVERIFIABLE_NEEDS_ENV`** with the exact missing dependency reason (never silently skipped!).
  - For every testable cluster, invokes the configured witness synthesizer LLM (default: `deepseek-flash`, `max_tokens: 32768`, ~\$0.005/cluster!) with the target file header + finding window + strictly defensive test-writing prompt.
  - Executes the synthesized test inside an isolated detached Git worktree via **`analysis/witness.RunWitness`** (remember: pass bare `-run TestWitness_<ID>` without `^`/`$` metacharacters!).
  - If `res.BaseHarnessError` is true (compilation/import/setup failure), automatically feeds the compiler error back to the synthesizer LLM for **up to 2 compile-fix retries** before recording `NEEDS_REVIEW`.
  - Records every `WitnessResult` (`CONFIRMED`, `DISMISSED_MITIGATED`, `VERIFIED_FIXED`, `PATCH_INEFFECTIVE`, `UNVERIFIABLE_NEEDS_ENV`, `NEEDS_REVIEW`), canonical `witness_sha256`, and total witness LLM spend.
  - Automatically feeds all verdicts into `compliance.EvaluatePosture` (excluding `DISMISSED_MITIGATED` and `VERIFIED_FIXED` from the release gate) and `proof.BuildExecutionProof`.
- **Commit:** `feat(witness): Phase 2 Sprint 5 - add automated 100%-finding defensive witness synthesis and verification loop`

---

### Phase B3 — Unified Pipeline API, Standalone CLI, Storage & Web UI

#### Sprint 6: End-to-End Orchestration Storage, REST API, `cmd/artex-audit` CLI & Analysis UI
- **Additive DB Table (`db/schema.sql` + `db/analysis.go`):** `audit_orchestration_runs` storing `run_id`, `repo_source`, `commit_sha`, `mode` (`incremental` | `benchmark`), `trial_count` (`1..3`), `models_json`, `status`, `progress_json`, `consensus_json`, `witness_summary_json`, `posture_json`, `proof_sha256`, `total_cost_usd`, `created_at`, `completed_at`.
- **REST API (`server/analysis_api.go` + `server/analysis_tools.go`):**
  - `POST /api/analysis/orchestrate` (admin-gated; accepts `repo_url` or `repo_dir`, `models[]`, `mode`, `trials`, `witness_all: true`) → launches background resumable pipeline and returns `run_id`.
  - `GET /api/analysis/orchestrate` & `GET /api/analysis/orchestrate/{id}` → returns live progress, consensus matrix, witness table, ASVS posture, and signed proof.
  - `POST /api/analysis/orchestrate/{id}/resume` → resumes any interrupted run from its per-shard/per-witness checkpoints.
  - Host tool `orchestrate_full_repo_audit` registered in `server/analysis_tools.go`.
- **Standalone CLI (`cmd/artex-audit/main.go`):**
  - One-command full pipeline:
    ```bash
    artex-audit --repo https://github.com/owner/repo \
      --models gemini-helium,deepseek-flash \
      --mode incremental \
      --witness-all \
      --out ./audit-report/
    ```
  - Automatically outputs `report.md`, `benchmark.json`, `execution_proof.json`, `posture.json`, and `sbom.cdx.json`.
- **Web UI (`web/src/app/(main)/function/analysis/page.tsx`, `web/src/lib/api.ts`, `web/src/lib/types.ts`):**
  - Add **"Connect Repository & Run Full Audit"** card (Git URL or local path input, model multi-select checkboxes, Incremental vs. 1–3 Trial Benchmark selector, "Witness 100% of Findings" toggle, live progress bar, Consensus Matrix table, and Witness Coverage breakdown).
- **Commit:** `feat(orchestrator): Phase 3 Sprint 6 - add unified orchestration API, artex-audit CLI, DB persistence, and Analysis UI`

---

## 6. Track C — Authorized Live-Domain Defensive Posture Auditing (2 Sprints)

> **Branch:** `feat/authorized-live-domain-posture` (after Track A hardening is merged!)  
> **Strict Safety Boundary:** Strictly **defensive posture & configuration auditing only** against targets with explicit written operator authorization stored in `db/security_validation.go` (approved scope allowlist + active time window). Zero active exploitation, zero brute forcing, zero credential attacks, zero DoS/load flooding.

- **Sprint 1 (`analysis/liveposture/`):**
  - Scope gatekeeper verifying target hostname/CIDR against an approved `ValidationPlan` (enforcing `window_start <= now <= window_end`, fixing `V5-17`, and blocking RFC1918/loopback/metadata IPs unless explicitly authorized for internal staging).
  - Passive & non-intrusive defensive posture checks:
    1. **TLS/HTTPS Posture:** Protocol version (TLS 1.2/1.3 only), cipher strength, certificate validity/expiry/SAN match, HSTS header (`max-age`, `includeSubDomains`, `preload`).
    2. **HTTP Security Headers & Cookies:** `Content-Security-Policy`, `X-Frame-Options` / `frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Set-Cookie` (`HttpOnly`, `Secure`, `SameSite`).
    3. **CORS Policy Check:** Safe benign `Origin` probe checking for dangerous `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true` or arbitrary origin reflection.
    4. **DNS Email & Domain Hygiene:** `SPF`, `DMARC`, `CAA`, `DNSSEC` record validation.
    5. **Safe Misconfiguration Checks:** Passive check for accidentally public `/.env`, `/.git/HEAD`, `/robots.txt`, `/security.txt`, open directory listings, and server version banner leakage (strictly rate-limited, single HEAD/GET per check, zero payloads).
  - Maps every finding directly into OWASP ASVS v4.0.3 (`V9`, `V14`, `V3`, `V13`) and generates a tamper-evident signed `ExecutionProof`.
- **Sprint 2 (API + CLI + UI):**
  - Wire `POST /api/analysis/live-posture` (admin-only + valid approved `ValidationPlan` ID), `artex-audit --live-domain https://authorized.example.com --plan-id <id>`, and Live Domain Posture card in Analysis UI.

---

## 7. Solved Pitfalls & Operational Gotchas (Read Before Coding!)

These issues were already discovered and solved empirically during Wave 1. Keep them top-of-mind so you never lose time re-hitting them:

1. **Linux `pnpm 11` Shebang-less Shim `ENOEXEC`:** Already fixed in `analysis/patch/patch.go` and `analysis/witness/witness.go` via safe explicit argv `sh <resolvedBin> <args...>` fallback (never `sh -c`). Preserve this behavior when refactoring!
2. **Gemini `gemini-4-neon` Reasoning Budget:** Must use `reasoning_effort: "medium"` and `max_tokens: 65536`. Setting `high` effort causes thinking tokens to consume the output budget and truncate JSON.
3. **Gemini Upstream Content Filter on Security Codebases:** Google Gemini's API returns `finish_reason: "content_filter: PROHIBITED_CONTENT"` ($0.00 billed, empty content) on files containing defensive security blocklists/regex signatures (`guard/`, `intercept/`). Handle gracefully as `provider_filtered`, log transparently, never retry endlessly, and never attempt filter evasion.
4. **DeepSeek Official API Usage Accounting:** Live model IDs are `deepseek-flash` (`DeepSeek-V4.1-Flash-1214`) and `deepseek-v4-pro` (`DeepSeek-V4-Pro-0813`). `usage.completion_tokens` **already includes** `completion_tokens_details.reasoning_tokens` (`prompt_tokens + completion_tokens == total_tokens`). Off-peak vs. peak 2x pricing window is 01:00–04:00 & 06:00–10:00 UTC Mon–Fri (excl. Chinese holidays).
5. **Witness `go test -run` Regex Anchors:** `analysis/patch.ValidateTestCommand` rejects `^` and `$` as shell metacharacters. Pass bare test names (`["go", "test", "-v", "-count=1", "-run", "TestWitness_V3_09", "./server"]`).
6. **Exact Go Struct JSON Tags:**
   - `witness.WitnessResult` uses `base_output`, `base_passed`, `base_harness_error`, `witness_sha256` (NOT `baseline_output`).
   - `compliance.PostureInput` uses exported PascalCase field names (`ProjectName`, `Issues`, `Patches`, `SBOM`) while `proof.ProofInput` and `witness.WitnessRequest` use `snake_case` JSON tags (`source_files_audited` is an `int`, `patch_candidates` is `[]proof.PatchBranchProof`).
7. **Vitest Workspace Test Discovery:** Some TypeScript monorepos restrict Vitest `include` patterns in `vitest.config.ts` to `tests/**/*.test.ts` (ignoring `src/`). The witness synthesizer should inspect `vitest.config.*` / `package.json` when choosing `test_file_path` for JS/TS repos.
8. **Go `debug/elf` vs. `debug/macho` Integer Overflow (`V2-01`):** Go 1.24 `debug/elf` rejects negative `int64` offsets, whereas `debug/macho` allows `Section64.Offset=64, Size=0xFFFFFFFFFFFFFFC0`, which panics at `inspectMachO:620` (`slice bounds out of range [64:0]`). Fix BOTH `inspectELF` and `inspectMachO` with overflow-safe subtraction (`off <= n && size <= n-off`).
9. **OpenRouter Wave 2 Models (`anthropic/claude-sonnet-5.6`, `anthropic/claude-opus-5.6`, `openai/gpt-6.2-sol`):** Pricing presets are already wired in `server/llm_presets.go`, and live Wave 2 benchmark execution is explicitly deferred until the user saves `OPENROUTER_API_KEY`.

---

## 8. Post-Build Full Self-Audit Acceptance Gate

Once **Track A** and **Track B** are merged to `main`, validate the entire platform end-to-end by running **Artex-veritas's own `artex-audit` CLI** against `Basrahtop/Artex-veritas` itself:
1. Confirm **100% of all non-test files (~448+ files)** are discovered and auto-sharded with **zero manual manifests**.
2. Confirm a second immediate `incremental` run makes **0 LLM calls** (100% cache hits) and re-audits **only** a single modified file when touched.
3. Confirm **100% of deduplicated findings** receive an explicit witness verdict (`CONFIRMED`, `DISMISSED_MITIGATED`, `VERIFIED_FIXED`, or `UNVERIFIABLE_NEEDS_ENV` — zero silently skipped findings).
4. Confirm all **20 previously confirmed Critical & High findings** from Wave 1 now return **`VERIFIED_FIXED`** (or no longer appear), and update `docs/benchmarks/` with the new before-vs-after OWASP ASVS posture score and signed Execution Proof SHA-256.
