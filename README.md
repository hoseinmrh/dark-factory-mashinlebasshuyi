# Relay — Starfield × BAND: Dark Factory 2026 (`exposure`)

- **Track:** `exposure`
- **Stages completed:** `stage-1/` through `stage-4/` (8/8, 20/20, 26/26, 32/32 public checks across stages; all 4 stages claimed cleanly in isolated Docker mode)
- **Autonomy:** **100% autonomous** — **1** human dispatch message across **2,101** Band room events (`206` agent text messages), **0** human follow-ups, **0** hand-edits to stage code
- **Delivery time:** **123.0 minutes** from first to last agent message (`2026-12-20T12:10:57Z` → `2026-12-20T14:13:55Z`; 123.9 min from human dispatch)
- **Factory architecture:** 4-seat autonomous Band Desktop factory (`relay01-lead`, `relay01-builder`, `relay01-analyst`, `relay01-reviewer`) running Codex (`gpt-6.2-sol` Medium + `gpt-6.3-astra` High/Medium) — see [`FACTORY.md`](FACTORY.md).

## Repository Layout

```text
.
├── README.md        This overview and quick verification instructions
├── FACTORY.md       Full factory architecture, seat roles, loaded skills, caught defects, usage, and benchmarks
├── mandates/        Generic, track-agnostic mandates for all 4 Band Desktop seats
├── skills/          Six generic, reusable operational skills loaded by the seats
├── room.json        Unchanged full-session Band room export of the official autonomous run
├── usage.json       Official token usage per model collected via `python -m harness usage`
├── stage-1/         Complete, self-contained Stage 1 service (Dockerfile, RUN.md, source)
├── stage-2/         Stage 1 extended to Stage 2 (four version ecosystems, slot sharing, browser dashboard)
├── stage-3/         Stage 2 extended to Stage 3 (dependency graph, via reachability, as_of history)
└── stage-4/         Stage 3 extended to Stage 4 (amendments, withdrawals, late events, known+as_of, accepted risk)
```

## Independent Verification Summary (2 vCPU / 3 GiB Docker)

- **13-Quarter Matched Matrix (90 days / 200 deployments, 1s deadline):** **13/13** completed through final audit, **66.25** weighted raw score (`Stage 1: 47.3`, `Stage 2: 54.8`, `Stage 3: 70.8`, `Stage 4: 73.3`), **`315 ms` peak latency** (685 ms headroom below the 1-second deadline).
- **Constructed Dependency & Slot-Sharing Edge Cases:** **32/32 PASS** (`0` Rule-4 rejections).
- **Concurrency Burst Audit:** **0/200 missed deadlines** under balanced 50-client concurrent load.
- **Browser Dashboard (`stage-2`..`stage-4`):** Self-contained HTML/CSS/JS, zero external requests, clean responsive layout and auth-error recovery verified across 30 browser checks.

## Quick Verification

From a checkout of `starfield-buildathon-2026` with its Python 3.12 virtual environment active:

```sh
python -m harness check <path-to-this-repo> --track exposure
python -m harness run --track exposure --repo <path-to-this-repo> --all --mode isolated
```

Each stage folder (`stage-1/` through `stage-4/`) also includes a standalone `Dockerfile` and `RUN.md` to build and run that stage directly.
