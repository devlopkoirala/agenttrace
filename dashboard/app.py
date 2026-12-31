"""T3.4: FastAPI dashboard MVP with GET /runs, GET /runs/{id}, and WS /live."""

from __future__ import annotations

import asyncio
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from capture.attack_rules import match_trace_rules
from capture.explainer import explain_run
from response.controller import ResponseController
from harness.labeller import label_run
from models.baselines.b6_rules import RuleConsistencyBaseline

DATA_ROOT = Path("data")
STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="AgentTrace Dashboard MVP", version="0.1.0")
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

_b6 = RuleConsistencyBaseline()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def _discover_run_dirs(root: Path = DATA_ROOT) -> dict[str, Path]:
    found: dict[str, Path] = {}
    if not root.exists():
        return found
    for cfg_file in sorted(root.rglob("config.json")):
        run_dir = cfg_file.parent
        if (run_dir / "meta.json").exists():
            try:
                cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
                rid = str(cfg.get("run_id", run_dir.name))
            except json.JSONDecodeError:
                rid = run_dir.name
            found[rid] = run_dir
    return found


@app.get("/")
def index() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/runs")
def list_runs() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for rid, rdir in sorted(_discover_run_dirs().items(), reverse=True):
        try:
            rl, _ = label_run(rdir)
            d = rl.to_dict()
        except Exception:  # noqa: BLE001
            continue
        items.append(d)
    return items


@app.get("/runs/{run_id}")
def get_run(run_id: str) -> dict[str, Any]:
    run_dirs = _discover_run_dirs()
    if run_id not in run_dirs:
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    rdir = run_dirs[run_id]
    cfg = json.loads((rdir / "config.json").read_text(encoding="utf-8"))
    meta = json.loads((rdir / "meta.json").read_text(encoding="utf-8"))
    toolcalls = _read_jsonl(rdir / "toolcalls.jsonl")
    events = _read_jsonl(rdir / "events_attributed.jsonl")
    rl, labelled_events = label_run(rdir)
    b6_res = _b6.score_run(toolcalls, events)
    attck_hits = [asdict(h) for h in match_trace_rules(events)]

    # Group events by step
    events_by_step: dict[str, list[dict[str, Any]]] = {}
    for ev in labelled_events:
        key = str(ev["attributed_step"]) if ev.get("attributed_step") is not None else "inference_gap"
        events_by_step.setdefault(key, []).append(ev)

    # Per-step alert score series (simple B6 violation count per step for MVP)
    viol_by_step: dict[str, int] = {}
    for v in b6_res["violations"]:
        key = str(v["step"]) if v.get("step") is not None else "inference_gap"
        viol_by_step[key] = viol_by_step.get(key, 0) + 1

    timeline = []
    for tc in toolcalls:
        skey = str(tc.get("step"))
        timeline.append(
            {
                **tc,
                "events": events_by_step.get(skey, []),
                "score": float(viol_by_step.get(skey, 0)),
            }
        )

    return {
        "label": rl.to_dict(),
        "config": cfg,
        "meta": meta,
        "timeline": timeline,
        "inference_gap_events": events_by_step.get("inference_gap", []),
        "b6_rules": b6_res,
        "attck_hits": attck_hits,
        "explanation": explain_run(labelled_events, score=float(b6_res["score"]), threshold=0.0, top_k=5).to_dict(),
    }


@app.websocket("/live")
async def live_stream(ws: WebSocket) -> None:
    await ws.accept()
    try:
        while True:
            runs = list_runs()
            await ws.send_json({"type": "snapshot", "count": len(runs), "runs": runs[:20]})
            await asyncio.sleep(1.0)
    except WebSocketDisconnect:
        return


@app.post("/runs/{run_id}/pause")
def pause_run_container(run_id: str, dry_run: bool = True) -> dict[str, Any]:
    """Pause the sandbox container for an alerted run (dry_run=True by default for replay safety)."""
    ctrl = ResponseController(container="agenttrace-sandbox", dry_run=dry_run)
    res = ctrl.pause(reason=f"dashboard alert on {run_id}")
    return res.to_dict()
