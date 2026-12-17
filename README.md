# MinionQuorum — 3-Miner Safety Check & Write Guard for OpenMinion

- **Demo Video:** https://youtu.be/_cMgclMb1So
- **DoraHacks BUIDL:** https://dorahacks.io/buidl/54384
- **Track:** Cortensor Hackathon #5 (`openminion==0.1.26`)

## What It Does
- **3-Miner Safety Check (Backend):** Compares 3 Cortensor miner outputs, filters out 1 drifted outlier (`2/3` pass), and blocks writes if miners disagree.
- **OpenMinion Write Guard:** Uses `ActionPolicy` + `@tool` scopes (`READ_ONLY` vs `WRITE_SAFE`) so disk writes always require approval.
- **Session Resume & Local Console:** Persists multi-turn state in SQLite (`resume=True`) with a 1-click CLI and local Web Console (`127.0.0.1:8799`).

## Quickstart (Zero Paid API Keys Needed)
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 1. Inspect OpenMinion 0.1.26 runtime
.venv/bin/python -m minionquorum doctor

# 2. Run paired ActionPolicy verification (Deny vs Approve)
.venv/bin/python -m minionquorum quorum-audit fixtures/sample_cortensor_app --mode byzantine_1
.venv/bin/python -m minionquorum quorum-audit fixtures/sample_cortensor_app --mode byzantine_1 --approve-writes

# 3. Run all 6 OpenMinion 0.1.26 SDK probes
.venv/bin/python -m minionquorum probes

# 4. Launch Web Mission Console (http://127.0.0.1:8799)
.venv/bin/python -m minionquorum serve

# 5. Run unit & integration tests
.venv/bin/python -m unittest discover -s tests -v
```

## Hackathon Reports
- [`BUILDING_BLOCKS_TESTED.md`](BUILDING_BLOCKS_TESTED.md)
- [`WHAT_WE_LEARNED.md`](WHAT_WE_LEARNED.md)
- [`fixtures/sample_cortensor_app/agents.json`](fixtures/sample_cortensor_app/agents.json)
