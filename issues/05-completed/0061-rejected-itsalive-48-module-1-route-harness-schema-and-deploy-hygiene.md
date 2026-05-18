# [CANCELLED] Rejected itsalive/48 — Module 1: Route Harness, Schema, And Deploy Hygiene

Confidence: 8/10 — Acceptance criterion 'CLI can be invoked through a testable entrypoint with mocked prompts, fetch, and filesystem' is not met. Live evidence from /Users/sam/dev/itsalive/.pollypm/worktrees/itsalive-48: git diff --exit-code master..HEAD -- cli/src/index.js returned cli_index_diff_exit=0, and cli/src/index.js lines 421-473 still contains the real firstDeploy path using global fetch/uploadFiles/sleep directly; line 747 still auto-runs main(). The smoke test passes 24/24 after rebuilding better-sqlite3, but tests/route-smoke.mjs lines 180-189 only call the new helper runFirstDeploy from cli/src/deploy.js; that does not exercise mocked prompts or the real CLI entrypoint. Fix by wiring the CLI flow through an injectable/exported entrypoint or refactoring index.js to use the helper, then cover mocked prompts, fetch, and filesystem through that path. Prior blockers are fixed: package-lock name is itsalive, route-smoke snapshots are ignored, and git status in the task worktree is clean.

Task `itsalive/48` was rejected by `russell` and returned to rework.

Current stage: `build`

Open the linked task in the task cockpit, or jump to the inbox thread to
review the full rejection note before the worker continues.
