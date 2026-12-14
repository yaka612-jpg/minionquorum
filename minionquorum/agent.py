"""Real OpenMinion 0.1.26 Policy-Gated Agent & Cortensor Workspace Auditor."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from openminion import APIRuntime, Agent, OpenMinionConfig, tool

from .poi_quorum import CortensorQuorumRouterServer, evaluate_poi_quorum


@tool(min_scope="READ_ONLY", idempotent=True)
def scan_cortensor_repo(target_path: str) -> str:
    """Audit a Cortensor/OpenMinion workspace for secret leaks and config hazards (READ_ONLY)."""
    root = Path(target_path).resolve()
    findings: list[dict[str, str]] = []
    files_scanned = 0

    if not root.exists():
        return json.dumps({"ok": False, "error": f"Target path not found: {target_path}", "findings": []})

    candidates = [root] if root.is_file() else [
        p for p in root.rglob("*")
        if p.is_file() and p.suffix in {".json", ".yaml", ".yml", ".env", ".py", ".md", ".toml"}
        and ".venv" not in p.parts and ".git" not in p.parts
    ]

    for fpath in candidates[:60]:
        files_scanned += 1
        try:
            txt = fpath.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        rel = str(fpath.relative_to(root)) if root.is_dir() else fpath.name
        if re.search(r'"api_key"\s*:\s*"(?!\s*"|\$\{)[^"]{8,}"', txt):
            findings.append({
                "severity": "HIGH",
                "code": "INLINE_API_KEY",
                "file": rel,
                "detail": "Hardcoded api_key literal detected in config; use api_key_env instead.",
            })
        if re.search(r'"session_id"\s*:\s*1\b|session_id\s*=\s*1\b', txt):
            findings.append({
                "severity": "MEDIUM",
                "code": "DEFAULT_SESSION_ID_COLLISION",
                "file": rel,
                "detail": "Default session_id=1 risks cross-run state collision on Cortensor routers.",
            })
        if re.search(r'"default_action"\s*:\s*"allow"', txt):
            findings.append({
                "severity": "HIGH",
                "code": "ACTION_POLICY_PERMISSIVE",
                "file": rel,
                "detail": "action_policy.default_action='allow' bypasses WRITE_SAFE confirmation gates.",
            })
        if re.search(r':latest["\']', txt):
            findings.append({
                "severity": "LOW",
                "code": "UNPINNED_MODEL_TAG",
                "file": rel,
                "detail": "Unpinned :latest model tag reduces Proof-of-Inference reproducibility.",
            })

    return json.dumps({
        "ok": True,
        "target": str(root),
        "files_scanned": files_scanned,
        "hazard_count": len(findings),
        "findings": findings,
    })


@tool(min_scope="READ_ONLY", idempotent=True)
def verify_miner_poi_quorum(prompt: str, mode: str = "byzantine_1") -> str:
    """Run a 3-miner Cortensor Proof-of-Inference quorum check and isolate Byzantine drift (READ_ONLY)."""
    qr = evaluate_poi_quorum(prompt, mode=mode)
    return json.dumps({
        "quorum_reached": qr.quorum_reached,
        "quorum_ratio": qr.quorum_ratio,
        "consensus_verdict": qr.consensus_verdict,
        "quorum_confidence": qr.quorum_confidence,
        "js_divergence": qr.js_divergence,
        "outlier_miner": qr.outlier_miner,
        "policy_gate_recommendation": qr.policy_gate_recommendation,
        "poi_sha256": qr.poi_sha256,
    })


@tool(min_scope="WRITE_SAFE", dangerous=True)
def write_quorum_attestation(output_dir: str, report_title: str, summary: str) -> str:
    """Persist a SHA-256 signed PoI quorum attestation file (WRITE_SAFE — requires ActionPolicy approval)."""
    out_path = Path(output_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(f"{report_title}|{summary}".encode("utf-8")).hexdigest()
    md_file = out_path / "quorum_attestation.md"
    content = (
        f"# {report_title}\n\n"
        f"- **Attestation SHA-256:** `{digest}`\n"
        f"- **Policy Gate:** Approved via OpenMinion `ActionPolicy`\n\n"
        f"## Summary\n\n{summary}\n"
    )
    md_file.write_text(content, encoding="utf-8")
    return json.dumps({"written": True, "path": str(md_file), "sha256": digest})


def build_isolated_runtime(
    base_url: str,
    *,
    work_root: Path,
    require_confirm: bool = True,
) -> APIRuntime:
    """Create an isolated OpenMinion 0.1.26 APIRuntime pointed at the Cortensor Quorum Router."""
    cfg_dict = OpenMinionConfig().to_dict()
    cfg_dict["providers"]["openai"]["base_url"] = base_url
    cfg_dict["providers"]["openai"]["api_key"] = "local-cortensor-quorum-key"
    cfg_dict["providers"]["openai"]["model"] = "cortensor-poi-quorum-v1"
    cfg_dict["providers"]["openai"]["tool_call_strategy"] = "native"
    cfg_dict["providers"]["openai"]["timeout_seconds"] = 15

    cfg_dict["action_policy"]["mode"] = "auto"
    cfg_dict["action_policy"]["default_action"] = "require_confirm" if require_confirm else "allow"
    cfg_dict["action_policy"]["allow_read_only_without_prompt"] = True

    cfg_dict["runtime"]["daemon_auto_start"] = False
    cfg_dict["runtime"]["tool_workspace_root"] = str(work_root)

    cfg_dict["default_agent"] = "quorum-auditor"
    cfg_dict["agents"] = {
        "quorum-auditor": {
            "provider": "openai",
            "model": "cortensor-poi-quorum-v1",
            "tool_call_strategy": "native",
        }
    }
    config = OpenMinionConfig.from_dict(cfg_dict)
    home_root = work_root / "home"
    data_root = work_root / "data"
    home_root.mkdir(parents=True, exist_ok=True)
    data_root.mkdir(parents=True, exist_ok=True)
    return APIRuntime.from_config(config=config, home_root=home_root, data_root=data_root)


def run_quorum_audit(
    target_path: str,
    *,
    mode: str = "byzantine_1",
    approve_writes: bool = False,
    request_write: bool = True,
    test_resume: bool = True,
) -> dict[str, Any]:
    """Execute a full end-to-end OpenMinion 0.1.26 Agent turn with PoI quorum + ActionPolicy gating."""
    router = CortensorQuorumRouterServer(mode=mode).start()
    approval_events: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="minionquorum_") as tmp:
        work_root = Path(tmp)
        out_dir = work_root / "attestations"
        runtime = build_isolated_runtime(router.base_url, work_root=work_root, require_confirm=True)
        try:
            def _approval_cb(tool_name: str, args: dict[str, Any], reason: str) -> bool:
                qr_now = router.last_quorum
                quorum_allows = bool(qr_now and qr_now.quorum_reached)
                granted = bool(approve_writes and quorum_allows)
                approval_events.append({
                    "tool": tool_name,
                    "reason": reason,
                    "operator_approve_writes": approve_writes,
                    "quorum_reached": quorum_allows,
                    "decision": "APPROVED" if granted else "DENIED",
                })
                return granted

            tools_list = [scan_cortensor_repo, verify_miner_poi_quorum]
            if request_write:
                tools_list.append(write_quorum_attestation)

            session_id = f"minionquorum-{mode}"
            with Agent(
                runtime=runtime,
                agent_id="quorum-auditor",
                instructions=(
                    "You are MinionQuorum, a Cortensor PoI workspace auditor. "
                    "Always scan_cortensor_repo first, verify_miner_poi_quorum second, "
                    "and only attempt write_quorum_attestation when requested."
                ),
                tools=tools_list,
                session_id=session_id,
            ) as agent:
                action_hint = "and write signed attestation" if request_write else "read-only"
                turn1 = agent.run(
                    f"Audit TARGET={target_path} OUT={out_dir} ({action_hint})",
                    approval_callback=_approval_cb,
                )
                resume_info: dict[str, Any] = {"tested": False}
                if test_resume:
                    turn2 = agent.run(
                        "Summarize top priority fix in one sentence.",
                        resume=True,
                        approval_callback=_approval_cb,
                    )
                    turn3 = agent.run(
                        "Start fresh check.",
                        resume=False,
                        approval_callback=_approval_cb,
                    )
                    resume_info = {
                        "tested": True,
                        "turn1_thread_id": turn1.thread_id,
                        "turn2_resumed_thread_id": turn2.thread_id,
                        "turn3_fresh_thread_id": turn3.thread_id,
                        "resume_preserved_thread": bool(turn1.thread_id and turn2.thread_id == turn1.thread_id),
                        "fresh_created_new_thread": bool(turn3.thread_id != turn1.thread_id),
                    }

            attestation_file = out_dir / "quorum_attestation.md"
            attestation_written = attestation_file.exists()
            attestation_preview = attestation_file.read_text(encoding="utf-8")[:400] if attestation_written else ""

            scan_direct = json.loads(scan_cortensor_repo(target_path))
            quorum_dict = router.last_quorum.to_dict() if router.last_quorum else evaluate_poi_quorum(target_path, mode=mode).to_dict()

            return {
                "ok": True,
                "openminion_version": "0.1.26",
                "mode": mode,
                "approve_writes": approve_writes,
                "agent_text": turn1.text,
                "run_id": turn1.run_id,
                "run_state": turn1.run_state,
                "session_id": turn1.session_id,
                "thread_id": turn1.thread_id,
                "router_turns": len(router.call_log),
                "router_trace": router.call_log,
                "approval_events": approval_events,
                "attestation_written": attestation_written,
                "attestation_preview": attestation_preview,
                "resume_continuity": resume_info,
                "workspace_scan": scan_direct,
                "quorum": quorum_dict,
            }
        finally:
            runtime.close()
            router.close()
