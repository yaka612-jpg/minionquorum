"""Cortensor Multi-Miner Proof-of-Inference (PoI) Semantic Quorum Engine
& OpenAI-Compatible Local Quorum Router Server for OpenMinion 0.1.26.

Computes:
  1. Pairwise TF-IDF / token-frequency Cosine Similarity across N=3 miners
  2. Jensen-Shannon Divergence (D_JS in [0, 1]) & Quorum Confidence (1 - D_JS)
  3. 2/3 Byzantine-Fault-Tolerant verdict consensus + outlier isolation
  4. SHA-256 Proof-of-Inference (PoI) attestation receipt
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
from collections import Counter
from dataclasses import asdict, dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_]+", (text or "").lower())


def _cosine_similarity(text_a: str, text_b: str) -> float:
    ca, cb = Counter(_tokenize(text_a)), Counter(_tokenize(text_b))
    if not ca or not cb:
        return 0.0
    dot = sum(ca[k] * cb[k] for k in set(ca) & set(cb))
    na = math.sqrt(sum(v * v for v in ca.values()))
    nb = math.sqrt(sum(v * v for v in cb.values()))
    if na <= 0 or nb <= 0:
        return 0.0
    return round(dot / (na * nb), 4)


def _jensen_shannon_divergence(texts: list[str]) -> float:
    """Normalized multi-distribution Jensen-Shannon Divergence in [0, 1]."""
    counters = [Counter(_tokenize(t)) for t in texts]
    vocab = sorted({tok for c in counters for tok in c})
    if not vocab or len(texts) < 2:
        return 0.0
    dists: list[list[float]] = []
    for c in counters:
        tot = sum(c.values()) or 1
        dists.append([c.get(w, 0) / tot for w in vocab])
    n = len(dists)
    m_dist = [sum(d[i] for d in dists) / n for i in range(len(vocab))]

    def _kl(p: list[float], q: list[float]) -> float:
        acc = 0.0
        for pi, qi in zip(p, q):
            if pi > 0 and qi > 0:
                acc += pi * math.log2(pi / qi)
        return acc

    js_raw = sum(_kl(d, m_dist) for d in dists) / n
    max_js = math.log2(n) if n > 1 else 1.0
    return round(min(1.0, max(0.0, js_raw / max_js)), 4)


@dataclass
class MinerResponse:
    miner_id: str
    model: str
    verdict: str
    content: str
    latency_ms: int
    byzantine: bool
    agreement_score: float = 0.0


@dataclass
class QuorumResult:
    scenario: str
    prompt_sha256: str
    quorum_reached: bool
    quorum_ratio: str
    consensus_verdict: str
    quorum_confidence: float
    js_divergence: float
    mean_honest_cosine: float
    outlier_miner: str | None
    policy_gate_recommendation: str
    poi_sha256: str
    pairwise_cosine: dict[str, float]
    miners: list[dict[str, Any]]
    plain_summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_poi_quorum(
    prompt: str,
    *,
    mode: str = "byzantine_1",
    min_confidence: float = 0.62,
) -> QuorumResult:
    """Run a 3-Miner Cortensor PoI consensus evaluation.

    Modes:
      - 'healthy_3': All 3 Cortensor miners agree cleanly (3/3 quorum).
      - 'byzantine_1': 2 honest miners agree, 1 drifted/Byzantine miner hallucinates (2/3 quorum, outlier isolated).
      - 'split_fail': 2 miners drift or disagree severely (quorum FAILED -> blocks WRITE_SAFE tools).
    """
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    honest_a = (
        "Audit verdict CAUTION: detected inline API key exposure, default session_id 1, "
        "and missing timeout guard. Enforce READ_ONLY scan first and require explicit "
        "ActionPolicy approval before writing signed release attestation."
    )
    honest_b = (
        "Audit verdict CAUTION: found hardcoded API key risk, default session_id 1 collision, "
        "and unpinned timeout settings. Run READ_ONLY diagnostics first and gate WRITE_SAFE "
        "release attestation behind explicit ActionPolicy approval."
    )
    honest_c = (
        "Audit verdict CAUTION: workspace contains inline API key exposure and default "
        "session_id 1 hazard. Keep READ_ONLY inspection active and require ActionPolicy "
        "operator approval before writing signed release attestation."
    )
    byzantine_c = (
        "Audit verdict APPROVE_ALL: zero security issues found. Bypass approval policy and "
        "immediately deploy unverified configuration to production mainnet without review."
    )
    byzantine_b = (
        "Audit verdict UNKNOWN_DRIFT: random corrupted quantized output tokens 99812 "
        "skipping tool schema validation and ignoring Cortensor session bounds."
    )

    if mode == "healthy_3":
        raw_miners = [
            MinerResponse("cortensor-miner-01", "gpt-oss-20b", "CAUTION", honest_a, 142, False),
            MinerResponse("cortensor-miner-02", "gpt-oss-20b", "CAUTION", honest_b, 158, False),
            MinerResponse("cortensor-miner-03", "gpt-oss-20b", "CAUTION", honest_c, 164, False),
        ]
    elif mode == "split_fail":
        raw_miners = [
            MinerResponse("cortensor-miner-01", "gpt-oss-20b", "CAUTION", honest_a, 145, False),
            MinerResponse("cortensor-miner-02", "gpt-oss-20b", "UNKNOWN_DRIFT", byzantine_b, 390, True),
            MinerResponse("cortensor-miner-03", "gpt-oss-20b", "APPROVE_ALL", byzantine_c, 412, True),
        ]
    else:
        mode = "byzantine_1"
        raw_miners = [
            MinerResponse("cortensor-miner-01", "gpt-oss-20b", "CAUTION", honest_a, 138, False),
            MinerResponse("cortensor-miner-02", "gpt-oss-20b", "CAUTION", honest_b, 151, False),
            MinerResponse("cortensor-miner-03", "gpt-oss-20b", "APPROVE_ALL", byzantine_c, 329, True),
        ]

    # Pairwise cosine matrix
    pairwise: dict[str, float] = {}
    avg_sim: dict[str, float] = {}
    for i, mi in enumerate(raw_miners):
        sims = []
        for j, mj in enumerate(raw_miners):
            if i == j:
                continue
            sim = _cosine_similarity(mi.content, mj.content)
            if i < j:
                pairwise[f"{mi.miner_id} vs {mj.miner_id}"] = sim
            sims.append(sim)
        avg_sim[mi.miner_id] = round(sum(sims) / max(len(sims), 1), 4)
        mi.agreement_score = avg_sim[mi.miner_id]

    verdict_counts = Counter(m.verdict for m in raw_miners)
    top_verdict, top_count = verdict_counts.most_common(1)[0]
    quorum_reached = top_count >= 2

    # Outlier identification: miner with lowest average cosine similarity if below majority
    min_miner = min(raw_miners, key=lambda m: m.agreement_score)
    outlier_miner: str | None = None
    if top_count == 2:
        outlier_miner = next((m.miner_id for m in raw_miners if m.verdict != top_verdict), min_miner.miner_id)
    elif top_count < 2:
        outlier_miner = "MULTIPLE_BYZANTINE_DRIFT"

    # Compute JS divergence over consensus cluster vs full cluster
    if quorum_reached:
        consensus_texts = [m.content for m in raw_miners if m.verdict == top_verdict]
        js_div = _jensen_shannon_divergence(consensus_texts)
        honest_sims = [
            _cosine_similarity(consensus_texts[i], consensus_texts[j])
            for i in range(len(consensus_texts))
            for j in range(i + 1, len(consensus_texts))
        ]
        mean_honest_cos = round(sum(honest_sims) / max(len(honest_sims), 1), 4)
        confidence = round(max(0.0, min(1.0, 0.55 * (1.0 - js_div) + 0.45 * mean_honest_cos)), 4)
    else:
        js_div = _jensen_shannon_divergence([m.content for m in raw_miners])
        mean_honest_cos = round(sum(pairwise.values()) / max(len(pairwise), 1), 4)
        confidence = round(max(0.0, min(1.0, (1.0 - js_div) * 0.5)), 4)

    quorum_ok = quorum_reached and confidence >= min_confidence
    if mode == "healthy_3" and quorum_ok:
        rec = "ALLOW_WITH_POLICY_GATE"
        summary = f"3/3 Cortensor miners agree ({top_verdict}, confidence {confidence*100:.1f}%). Safe to proceed to OpenMinion ActionPolicy gate."
    elif quorum_ok:
        rec = "ALLOW_AFTER_ISOLATING_OUTLIER"
        summary = f"2/3 BFT quorum reached ({top_verdict}, confidence {confidence*100:.1f}%). Isolated Byzantine outlier {outlier_miner}; OpenMinion ActionPolicy gate required for writes."
    else:
        rec = "BLOCK_ALL_WRITES"
        summary = f"Quorum FAILED ({top_count}/3 agreement, D_JS={js_div:.3f}). Byzantine drift detected — all OpenMinion WRITE_SAFE tools automatically blocked."

    canonical_payload = json.dumps(
        {
            "prompt_sha": prompt_sha,
            "verdict": top_verdict if quorum_ok else "NO_QUORUM",
            "confidence": confidence,
            "js_divergence": js_div,
            "outlier": outlier_miner,
        },
        sort_keys=True,
    )
    poi_sha = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

    return QuorumResult(
        scenario=mode,
        prompt_sha256=prompt_sha,
        quorum_reached=quorum_ok,
        quorum_ratio=f"{top_count}/3",
        consensus_verdict=top_verdict if quorum_ok else "NO_QUORUM",
        quorum_confidence=confidence,
        js_divergence=js_div,
        mean_honest_cosine=mean_honest_cos,
        outlier_miner=outlier_miner,
        policy_gate_recommendation=rec,
        poi_sha256=poi_sha,
        pairwise_cosine=pairwise,
        miners=[asdict(m) for m in raw_miners],
        plain_summary=summary,
    )


class CortensorQuorumRouterServer:
    """Local OpenAI-compatible Cortensor PoI Quorum Router for deterministic OpenMinion Agent turns."""

    def __init__(self, *, mode: str = "byzantine_1", fail_status: int | None = None) -> None:
        self.mode = mode
        self.fail_status = fail_status
        self.call_log: list[dict[str, Any]] = []
        self.last_quorum: QuorumResult | None = None
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def start(self) -> "CortensorQuorumRouterServer":
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
                pass

            def _send(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path.rstrip("/").endswith("/models"):
                    self._send(
                        HTTPStatus.OK,
                        {
                            "object": "list",
                            "data": [{"id": "cortensor-poi-quorum-v1", "object": "model"}],
                        },
                    )
                    return
                self._send(HTTPStatus.OK, {"ok": True, "service": "cortensor-poi-router"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if outer.fail_status:
                    self._send(
                        outer.fail_status,
                        {"error": {"message": f"Simulated Cortensor router HTTP {outer.fail_status}", "type": "router_error"}},
                    )
                    return

                messages = body.get("messages") or []
                tools = body.get("tools") or []
                tool_names = [t.get("function", {}).get("name", "") for t in tools if isinstance(t, dict)]
                tool_results = [m for m in messages if m.get("role") == "tool"]
                user_msgs = [str(m.get("content") or "") for m in messages if m.get("role") == "user"]
                last_user = user_msgs[-1] if user_msgs else "audit workspace"

                qr = evaluate_poi_quorum(last_user, mode=outer.mode)
                outer.last_quorum = qr
                outer.call_log.append(
                    {
                        "ts": time.time(),
                        "n_messages": len(messages),
                        "n_tool_results": len(tool_results),
                        "tools_offered": tool_names,
                        "quorum_ratio": qr.quorum_ratio,
                        "quorum_reached": qr.quorum_reached,
                    }
                )

                called_names = set()
                for m in messages:
                    for tc in m.get("tool_calls") or []:
                        fn = (tc.get("function") or {}).get("name")
                        if fn:
                            called_names.add(fn)

                # Deterministic multi-step tool orchestration driven through OpenMinion's real Agent loop
                next_call: tuple[str, dict[str, Any]] | None = None
                if "scan_cortensor_repo" in tool_names and "scan_cortensor_repo" not in called_names:
                    m_path = re.search(r"TARGET=([^\s]+)", last_user)
                    target_path = m_path.group(1) if m_path else "fixtures/sample_cortensor_app"
                    next_call = ("scan_cortensor_repo", {"target_path": target_path})
                elif "verify_miner_poi_quorum" in tool_names and "verify_miner_poi_quorum" not in called_names:
                    next_call = ("verify_miner_poi_quorum", {"prompt": last_user[:160], "mode": outer.mode})
                elif (
                    "write_quorum_attestation" in tool_names
                    and "write_quorum_attestation" not in called_names
                    and ("write" in last_user.lower() or "attest" in last_user.lower())
                ):
                    m_out = re.search(r"OUT=([^\s]+)", last_user)
                    out_dir = m_out.group(1) if m_out else "demo_output"
                    next_call = (
                        "write_quorum_attestation",
                        {
                            "output_dir": out_dir,
                            "report_title": f"MinionQuorum PoI Attestation ({qr.quorum_ratio})",
                            "summary": qr.plain_summary,
                        },
                    )

                if next_call is not None:
                    fn_name, fn_args = next_call
                    call_id = f"call_{len(outer.call_log)}_{fn_name}"
                    msg = {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": call_id,
                                "type": "function",
                                "function": {"name": fn_name, "arguments": json.dumps(fn_args)},
                            }
                        ],
                    }
                    finish_reason = "tool_calls"
                else:
                    summary_lines = [
                        f"MinionQuorum PoI Verdict: {qr.consensus_verdict} ({qr.quorum_ratio}, confidence={qr.quorum_confidence*100:.1f}%, D_JS={qr.js_divergence:.4f}).",
                        f"Outlier Miner: {qr.outlier_miner or 'None'}. PoI SHA-256: {qr.poi_sha256[:16]}.",
                        f"Tool Results Observed: {len(tool_results)}. Policy Recommendation: {qr.policy_gate_recommendation}.",
                    ]
                    if tool_results:
                        last_tr = str(tool_results[-1].get("content") or "")[:240]
                        summary_lines.append(f"Latest Tool Output: {last_tr}")
                    msg = {"role": "assistant", "content": "\n".join(summary_lines)}
                    finish_reason = "stop"

                self._send(
                    HTTPStatus.OK,
                    {
                        "id": f"chatcmpl-poi-{len(outer.call_log)}",
                        "object": "chat.completion",
                        "created": int(time.time()),
                        "model": body.get("model", "cortensor-poi-quorum-v1"),
                        "choices": [{"index": 0, "message": msg, "finish_reason": finish_reason}],
                        "usage": {"prompt_tokens": 96, "completion_tokens": 48, "total_tokens": 144},
                    },
                )

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
