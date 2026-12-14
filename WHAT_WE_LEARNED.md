# What We Learned — Actionable Feedback for OpenMinion `0.1.26` & Cortensor

This report documents concrete, reproducible engineering observations discovered while building **MinionQuorum** on `openminion==0.1.26` (Python `3.14.11`). Every finding can be reproduced in ~12 seconds with:

```bash
.venv/bin/python -m minionquorum probes
```

---

## Finding 1 — `approval_callback` Receives `tool_call_id` in the `reason` Parameter

- **Repro:** Run `.venv/bin/python -m minionquorum quorum-audit fixtures/sample_cortensor_app --mode byzantine_1`
- **Expected:** `_ApprovalCallback = Callable[[str, dict[str, Any], str], bool]` passes a human-readable policy rationale (e.g., `"Tool 'write_quorum_attestation' requires WRITE_SAFE confirmation under action_policy.default_action=require_confirm"`).
- **Actual (`openminion 0.1.26`):** `reason` receives the raw LLM tool call ID (e.g., `"call_6_write_quorum_attestation"`).
- **Impact & Recommendation:** Interactive approval UIs (CLI prompts, web consoles, or Telegram/Slack bots) need to explain *why* an action is gated. Recommend passing structured policy rationale in `reason` (or adding an optional `ApprovalRequest` dataclass carrying `tool_name`, `tool_call_id`, `min_scope`, `dangerous`, and `policy_rule`).

---

## Finding 2 — BrainBridge Turn Amplification (`10` Completion Calls for a `3`-Tool Run)

- **Repro:** Inspect `router_turns` in `.venv/bin/python -m minionquorum quorum-audit fixtures/sample_cortensor_app --approve-writes --no-resume`
- **Observed:** A single `Agent.run()` invoking 3 tools (`scan_cortensor_repo` → `verify_miner_poi_quorum` → `write_quorum_attestation`) issued **10 `POST /v1/chat/completions`** calls through `BrainBridgeService` (internal planning/context/classifier turns + tool turns).
- **Why It Matters for Cortensor:** Decentralized Cortensor miners (`cortensor-portal` / `cortensor-router`) incur real per-call latency variance and `$COR` inference cost. When combined with multi-miner Proof-of-Inference (PoI) verification (`N=3`), `10 × 3 = 30` miner calls per turn becomes noticeable.
- **Recommendation:** Expose an opt-in `Agent(..., lightweight_turn=True)` or `runtime.brain_integration_mode="direct_tool_loop"` flag for deterministic tool agents targeting decentralized inference endpoints, cutting completion round-trips from ~10 to ~4 (~60% latency/cost savings).

---

## Finding 3 — `APIRuntime.from_config()` Emits Unfiltered Bootstrap Logs into CLI Pipes

- **Repro:** Run `.venv/bin/python -m minionquorum probes | jq .`
- **Observed:** Even when the host application calls `logging.getLogger("openminion").setLevel(logging.ERROR)` before initializing `APIRuntime.from_config(...)`, OpenMinion's bootstrap emits 35+ `INFO` lines (`openminion.modules.tool.bootstrap: ... registered via REGISTRAR` and SQLite migration `v1`–`v10` logs).
- **Impact & Recommendation:** Breaks machine-readable JSON CLI pipelines unless callers also override `config.runtime.log_level` or redirect stderr. Recommend adding `logging_mode="quiet"` parity to `APIRuntime.from_config()` (matching `APIRuntime.from_config_path(..., logging_mode=...)`).

---

## What Worked Great in OpenMinion `0.1.26`

1. **Zero-Friction Python 3.14 Installation:** `openminion==0.1.26` and all transitive dependencies installed cleanly from binary wheels on macOS arm64 Python `3.14.11`.
2. **Real `ActionPolicy` Safety Boundaries:** Paired `--deny-writes` vs `--approve-writes` execution reliably prevented unapproved disk writes while permitting `READ_ONLY` tools without prompting.
3. **Rock-Solid SQLite `resume=True` Thread Isolation:** Multi-turn thread continuity (`turn2.thread_id == turn1.thread_id`) and fresh-thread isolation (`turn3.thread_id != turn1.thread_id`) worked identically to CLI `run --resume`.
4. **Clean `ProviderError` Abstraction:** Simulated Cortensor HTTP `503` outages mapped cleanly to `ProviderError(code="PROVIDER_ERROR")` without leaking raw `httpx` tracebacks.
