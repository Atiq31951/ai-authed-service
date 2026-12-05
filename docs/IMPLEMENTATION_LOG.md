# Implementation Log — auth-service

> Append-only record of every feature change. One entry per step, newest at the bottom.
> Format and rules: `docs/auth-service-plan.md` §16.4. Reviews live in `docs/reviews/`.

---

## Step 0 — Project docs  (2026-12-04)
**Status:** committed

### What changed
| File | Change |
|---|---|
| `AGENTS.md` | New. Entry point for agents/new threads: project summary, stack, working rules + consent gates, locked decisions, layout, commands, conventions, current state. |
| `docs/auth-service-plan.md` | New (v2.4). Full implementation plan merged from v1 + chat decisions; working agreement (§16), progress tracker (§17). |
| `docs/IMPLEMENTATION_LOG.md` | New. This file. |
| `CLAUDE.md` | New. Single line `@AGENTS.md` so Claude Code loads the same rules. |

### Why (short)
- A new thread or a different agent must be able to pick up the exact state and rules without reading the chat history.
- `AGENTS.md` is short and read first; the plan is the detailed source of truth; this log records what actually changed per step.

### Alternatives considered
- Only the plan file — too long to be the entry point; key rules get buried.
- `CLAUDE.md` instead of `AGENTS.md` — only read by Claude Code; `AGENTS.md` is read by most agents (a `CLAUDE.md` with `@AGENTS.md` can be added later).
- Git history as the only log — commit messages are intentionally short and don't hold the why/alternatives.

### Tests added
- None (docs only).

### Review
- Not required (no code). Docs reviewed by Atiq directly.

### Known follow-ups
- Open decisions in plan §14.

---

## Step 0.1 — Workflow update: roles, pipeline order, model per task  (2026-12-05)
**Status:** awaiting commit approval

### What changed
| File | Change |
|---|---|
| `docs/auth-service-plan.md` | v2.5. §16 reworked: §16.2 roles (builder, reviewer subagent, explainer subagent, optional external Claude Code); §16.3 pipeline reordered; §16.7 reviewer + explainer prompts; §16.9 model-per-task table. Step 0 marked committed in §17. |
| `AGENTS.md` | Rules section rewritten to match §16.2/§16.3; model/token-hygiene notes; current state updated. |
| `docs/IMPLEMENTATION_LOG.md` | Step 0 status → committed; this entry. |

### Why
- Keep the main thread for coding only so its context stays small.
- Separate reviewer and explainer: a reviewer must hunt for faults; an explainer presents the code — combining them softens the review.
- Bangla costs more tokens than English, so the detailed Bangla explanation is produced once, after review fixes, from the English log; a short summary is given before review so Atiq still sees the change early.
- The explainer starts with no context, so it may only use the log/diff/review — the log's Why/Alternatives must be complete.

### Alternatives considered
- One subagent for review + explanation — not chosen: conflicting goals, and the explanation would go stale after fixes.
- Detailed Bangla explanation both before and after review — not chosen: doubles Bangla token cost.
- Builder explains in Bangla in the main thread — not chosen: grows the main context; every later message pays for it.
- Only an external Claude Code terminal reviewer — kept as optional for security steps; subagent is the default because it needs no manual handoff.

### Tests added
- None (docs only).

### Review
- Not required (no code).

### Known follow-ups
- Open decisions in plan §14.
