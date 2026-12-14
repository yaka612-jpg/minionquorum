# MinionQuorum — Byzantine PoI Quorum Verifier & Policy-Gated Auditor on OpenMinion `0.1.26`

> Built for **Cortensor Hackathon #5** using the **`openminion==0.1.26`** Python SDK.
>
> - **Demo Video (103s, 1080p Narrated Walkthrough):** [`https://youtu.be/IDJuiaTljr0`](https://youtu.be/IDJuiaTljr0)
> - **Public Repository:** [`https://github.com/yaka612-jpg/minionquorum`](https://github.com/yaka612-jpg/minionquorum)

**MinionQuorum** protects decentralized Cortensor + OpenMinion agent workflows from single-miner hallucination, quantization drift, and unsafe tool mutations. It combines a **3-Miner Byzantine Proof-of-Inference (PoI) Semantic Quorum Engine** (Pairwise Cosine Similarity + Jensen-Shannon Divergence $D_{JS}$ + SHA-256 PoI Attestation) with a real **OpenMinion `0.1.26` Policy-Gated Agent** (`APIRuntime`, `READ_ONLY` vs `WRITE_SAFE` `@tool` scopes, `ActionPolicy` approval callbacks, and durable SQLite `resume=True` session continuity).

---

## Why MinionQuorum Matters for Cortensor Builders

When an OpenMinion agent calls a decentralized inference network (`cortensor-portal` / `cortensor-router`), a single drifted or Byzantine miner can approve an unsafe release or emit a bad tool call. **MinionQuorum** enforces a two-layer safety boundary before any `WRITE_SAFE` tool can touch disk:

1. **Layer 1 — Quantitative PoI Quorum (`minionquorum/poi_quorum.py`):** Evaluates 3 miner responses, computes pairwise token-frequency cosine similarity and normalized **Jensen-Shannon Divergence ($D_{JS} \in [0, 1]$)**, isolates Byzantine outliers (`2/3` BFT quorum), and automatically blocks all writes if quorum fails (`split_fail`).
2. **Layer 2 — OpenMinion `0.1.26` `ActionPolicy` Gate (`minionquorum/agent.py`):** Runs real `APIRuntime` + `Agent.run(..., approval_callback=...)` with `@tool(min_scope="READ_ONLY")` workspace hygiene scanning and `@tool(min_scope="WRITE_SAFE", dangerous=True)` signed attestation persistence.

---

## Quickstart (100% Reproducible, Zero Paid API Keys Needed)

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 1. Inspect installed OpenMinion 0.1.26 runtime
.venv/bin/python -m minionquorum doctor

# 2. Run paired ActionPolicy verification (Deny vs Approve writes under Byzantine drift)
.venv/bin/python -m minionquorum quorum-audit fixtures/sample_cortensor_app --mode byzantine_1
.venv/bin/python -m minionquorum quorum-audit fixtures/sample_cortensor_app --mode byzantine_1 --approve-writes

# 3. Run all 6 empirical OpenMinion 0.1.26 SDK diagnostic probes
.venv/bin/python -m minionquorum probes

# 4. Launch the interactive Web Mission Console (http://127.0.0.1:8799)
.venv/bin/python -m minionquorum serve

# 5. Run the automated unit & OpenMinion integration test suite
.venv/bin/python -m unittest discover -s tests -v
```

---

## Required Hackathon Notes & Empirical Findings

- **Building Blocks Tested:** [`BUILDING_BLOCKS_TESTED.md`](BUILDING_BLOCKS_TESTED.md)
- **What We Learned (3 Reproducible OpenMinion `0.1.26` Findings + Maintainer Recommendations):** [`WHAT_WE_LEARNED.md`](WHAT_WE_LEARNED.md)
- **Sample Vulnerable Cortensor Workspace Fixture:** [`fixtures/sample_cortensor_app/agents.json`](fixtures/sample_cortensor_app/agents.json)

---

*Built with `openminion==0.1.26` for Cortensor Hackathon #5. Zero secrets or credentials committed.*
