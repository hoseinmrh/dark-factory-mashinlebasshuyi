# Factory Design (`FACTORY.md`)

## 1. Overview & Standing It Up

**Relay** is a **4-seat generic autonomous software factory** running in [Band Desktop](https://docs.band.ai/band-desktop) on Codex (`gpt-6.2-sol` and `gpt-6.3-astra`). Every mandate in [`mandates/`](mandates/) and every skill in [`skills/`](skills/) is 100% track-agnostic and passes `harness check` with zero vocabulary leaks across both `exposure` and `toy` tracks. Another team can point these exact mandates and skills at any multi-stage service specification without changing a line of `mandates/`.

### Prerequisites & Setup
- **Band Desktop (v0.6.3)** + **Codex CLI (v0.179.0)** + **Docker Desktop** (2 vCPU / 3 GiB isolated container limits).
- Four persistent Band-owned seats configured with distinct Git identities, empty saved memory, scoped permission routing through the lead, and their exact mandates + generic skills:
  - [`mandates/relay01-lead.md`](mandates/relay01-lead.md) → `@relay01-lead`
  - [`mandates/relay01-builder.md`](mandates/relay01-builder.md) → `@relay01-builder`
  - [`mandates/relay01-analyst.md`](mandates/relay01-analyst.md) → `@relay01-analyst`
  - [`mandates/relay01-reviewer.md`](mandates/relay01-reviewer.md) → `@relay01-reviewer`
- Six generic operational skills included under [`skills/`](skills/): `complexity-review`, `contract-verification`, `domain-optimization`, `performance-engineering`, `permission-handling`, and `product-prioritization`.
- Open a fresh private Band room containing all four seats, initialize an empty Git repository, and send **one** dispatch prompt tagging `@relay01-lead` with the absolute workspace paths, track name, and ordered specification paths. After that single message, send zero human replies, hints, or approvals until Stage 4 is frozen.

---

## 2. Seat Architecture & Ownership

| Seat | Role | Harness & Model | Effort | Responsibilities |
|---|---|---|---|---|
| `relay01-lead` | Coordinator & Stage-Gate Lead | Codex · `gpt-6.2-sol` | `medium` | Reads only the active stage brief, delivers complete verbatim specs to all three teammates via direct `@handle` mentions, approves scoped tool requests, tracks exact commit SHAs, enforces stage freezes and no-overshoot boundaries. Writes zero production code. |
| `relay01-builder` | Service, Persistence & UI | Codex · `gpt-6.2-sol` | `medium` | Implements the HTTP service, validation and error-precedence pipeline, crash-safe durable storage, cross-stage state import/export, self-contained browser dashboard, `Dockerfile`, and `RUN.md`. Integrates analyst modules and commits cleanly. |
| `relay01-analyst` | Optimization & Domain Algorithms | Codex · `gpt-6.3-astra` | `high` | Designs, implements, and benchmarks the quantitative optimization policy, dependency/version/temporal submodules, and scaling behavior against stage simulators; hands off verified file hashes and measured comparisons before integration. |
| `relay01-reviewer` | Independent QA & Verifier | Codex · `gpt-6.3-astra` | `medium` | Never edits production code. Independently verifies each exact committed SHA against the full specification, concurrency bursts, crash durability, cross-stage upgrades, browser UI behavior, full-duration 1-second-deadline simulator audits, and isolated Docker harness checks. |

```mermaid
flowchart LR
  H["Human (1 Dispatch)"] -->|"@relay01-lead"| L["relay01-lead (gpt-6.2-sol Medium)"]
  L -->|"Service + Storage + UI"| B["relay01-builder (gpt-6.2-sol Medium)"]
  L -->|"Policy + Domain Submodules"| A["relay01-analyst (gpt-6.3-astra High)"]
  L -->|"Independent Verification"| R["relay01-reviewer (gpt-6.3-astra Medium)"]
  A -->|"Verified Modules + Hashes"| B
  B -->|"Committed SHA"| R
  R -->|"Defect Report + Repro"| L
  R -->|"Signed-Off SHA + Audits"| L
```

---

## 3. Key Design Choices & Rationale

1. **Asymmetric Model Pairing (`gpt-6.2-sol` + `gpt-6.3-astra`):** Assigning `gpt-6.3-astra` (High) to the analyst and `gpt-6.3-astra` (Medium) to the independent reviewer concentrates deep algorithmic and adversarial reasoning on optimization, temporal complexity, and defect discovery, while `gpt-6.2-sol` (Medium) keeps lead coordination and builder integration fast and consistent.
2. **Verbatim Complete Spec Delivery at Every Stage:** Early practice runs showed that paraphrasing or referencing earlier room messages caused subtle contract omissions. `relay01-lead` delivers the complete, unmodified specification text to all three teammates on every stage opening.
3. **Serialized Clean Integration with Independent Read-Only Review:** `relay01-analyst` develops and measures standalone policy/domain modules with exact file hashes; `relay01-builder` integrates and commits; `relay01-reviewer` audits the exact committed SHA sequentially (one Docker check at a time so CPU/memory limits are never distorted) and rejects any missed deadline or contract defect before stage freeze.
4. **Shared Journal-Replay Architecture:** Reusing live write paths during durable journal replay keeps crash recovery and state import/export maintainable and consistent across Stages 1–4.

---

## 4. What Failed During Practice Runs & How We Fixed the Factory

1. **Late Historical-Read Timeouts (Relay 06 / 07 / 09-B):** Earlier builds passed all 86 public smoke checks but timed out (`> 1.0s`) on `GET /exposures` or `POST /plans` during full 90-day quarters and final history audits.
   - *Generic fix:* Required full-duration simulator trials through the final audit under 2 vCPU / 3 GiB container limits before stage acceptance, returning any missed deadline for repair even when every call eventually succeeded.
2. **Incomplete Handoffs & Silent Stalls (Relay 07 / 09):** Omitting full assignments on later stages and host idle-sleep interruptions broke unattended delivery.
   - *Generic fix:* Enforced complete verbatim spec delivery on every stage transition, scoped lead-managed permission routing, and AC/no-standby host discipline.
3. **Model Stopping-Condition & Retry Bugs (Pre-Relay 14 Probes):** Synthetic preflight probes revealed that earlier `gpt-6-sol` missed a greedy stopping condition that `gpt-6.2-sol` and `gpt-6.3-astra` handled cleanly, and confirmed `gpt-6.3-astra` Medium caught both contract and timing defects during review.
   - *Generic fix:* Upgraded the roster to `gpt-6.2-sol` (Medium) on Lead/Builder and `gpt-6.3-astra` (High/Medium) on Analyst/Reviewer, paired with six generic operational skills (`skills/`).

---

## 5. How the Factory Caught & Recovered From Bad Work (Real Evidence in `room.json`)

Both production repairs below occurred 100% autonomously inside [`room.json`](room.json) and are preserved in the original Git history:

1. **Stage 1 — Concurrent Fleet Summary Latency (`4bbc184` → `f07e942`):**
   - After `relay01-builder` committed initial Stage 1 (`4bbc184`), `relay01-reviewer`'s independent concurrency load check exposed contention under simultaneous summary reads.
   - `relay01-builder` implemented committed fleet-summary caching in commit **`f07e942`** (*"Cache committed fleet summaries under concurrent load"*), which `relay01-reviewer` re-verified cleanly (`0/200` missed deadlines in post-run concurrent burst audits).
2. **Stage 4 — Dense Stage 4 Import / Temporal Replay Latency (`db5ce24` → `34d360c`):**
   - After `relay01-builder` committed initial Stage 4 (`db5ce24`), `relay01-reviewer`'s independent dense-transfer and late-scan audit caught slow temporal replay on large Stage 4 imports.
   - `relay01-builder` refactored replay to share temporal work in commit **`34d360c`** (*"Share temporal replay work for dense Stage 4 imports"*). `relay01-reviewer` re-verified the exact commit and signed off at `2026-12-20T14:13:15Z`, followed by `relay01-lead` freezing Stage 4 at `14:13:42Z`.

---

## 6. Measured Delivery Time, Model Spend & Independent Benchmarks

| Metric | Measured Value |
|---|---|
| Highest completed stage | `stage-4` (4/4 contiguous stages: 8/8, 20/20, 26/26, 32/32 public checks) |
| Human messages in `room.json` | **1** (out of 2,101 total room events; 206 agent text messages across all 4 seats) |
| Delivery time (first to last agent message) | **123.0 minutes** (`2026-12-20T12:10:57Z` → `2026-12-20T14:13:55Z`; 123.9 min from human dispatch at `12:10:01Z`) |
| Stage commits (UTC+1) | Stage 1: `4bbc184` → `f07e942` (`13:18`) · Stage 2: `2931bee` (`13:32`) · Stage 3: `b4d3ea5` (`13:48`) · Stage 4: `db5ce24` → `34d360c` (`14:30`) |

### Official Token Usage (`usage.json`)

Collected via `python -m harness usage` across all 4 seat sessions (`usage.json`):

| Model | Seats | Sessions | Input Tokens | Cache Read Tokens | Output Tokens |
|---|---|---:|---:|---:|---:|
| `gpt-6.2-sol` | `relay01-lead` (Med), `relay01-builder` (Med) | 2 | 471,097 | 82,150,844 | 116,627 |
| `gpt-6.3-astra` | `relay01-analyst` (High), `relay01-reviewer` (Med) | 2 | 577,299 | 62,851,484 | 96,542 |
| **Total** | **4 seats** | **4** | **1,048,396** | **145,002,328** | **213,169** |

*(Note: `gpt-6.3-astra` is unpriced in the pinned organizer pricing table; exact token counts for both models are preserved verbatim in [`usage.json`](usage.json).)*

### Independent Post-Run Benchmarks (2 vCPU / 3 GiB Docker, 90-Day / 200-Deployment Quarters)

| Metric | Measured Result |
|---|---|
| 13-quarter matched matrix completion | **13 / 13** passed through final audit |
| Per-stage estimated score (`held.quarter_score` vs. starting policy) | Stage 1: **47.3** · Stage 2: **54.8** · Stage 3: **70.8** · Stage 4: **73.3** |
| Weighted raw score (10 / 20 / 30 / 40%) | **66.25** |
| Peak response latency across all 13 completed quarters | **315 ms** (685 ms headroom below 1,000 ms deadline; p95 plan latency `64.2 ms`) |
| 32 constructed dependency & shared-slot edge cases | **32 / 32 PASS** (`0` Rule-4 rejections) |
| Balanced 50-client concurrent burst audit | **0 / 200** missed deadlines |
| Browser UI audit (desktop + mobile) | Clean auth-error recovery, exact labels, zero external requests across 30 browser checks |
