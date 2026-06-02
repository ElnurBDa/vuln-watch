"""ARQ worker — scan jobs: clone, Syft, Trivy, persist SBOM + findings."""

import asyncio
import json
import shutil
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from arq import cron

from app.redis_config import arq_redis_settings, export_redis_url_to_env

# Must run before any third-party that imports CrewAI / litellm reads
# REDIS_URL (CrewAI's lock_store calls Redis.from_url(REDIS_URL)
# directly and would otherwise see an unauth'd URL when the project
# uses a separate REDIS_PASSWORD).
export_redis_url_to_env()
from bson import ObjectId
from cryptography.fernet import Fernet, InvalidToken
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import ReturnDocument

from app.agents.auto_merger import auto_merge_agent_sweep
from app.agents.ci_gate import pr_ci_wait_job, pr_state_sweep_job
from app.compliance.trajectory import take_snapshots_job as compliance_trajectory_snapshot_job
from app.agents.crew_broker import (
    agent_classifier_job,
    agent_policy_job,
    agent_remediation_job,
    agent_scanner_job,
)
from app.arq_pool import get_arq_pool
from app.config import settings
from app.llm_settings.service import LLM_DOC_ID, apply_llm_overrides
from app.pipeline.models import parse_pipeline
from app.risk_intel.drift import detect_risk_drift
from app.risk_intel.feeds import bootstrap_risk_feeds_if_empty, refresh_risk_feeds
from app.scan_tools.proc import CancelledSubprocess
from app.scan_tools.risk import backfill_risk_scores_job
from app.scheduler import auto_trigger_scheduled_scans
from app.issue_trackers.service import create_tracker_issue
from app.issue_trackers.sync import poll_tracker_links
from app.reports.service import generate_scheduled_reports
from app.webhooks.service import deliver_webhook


class ScanCancelled(Exception):
    """Raised when cancel_requested / force-cancel is seen on the scan document."""


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _row_sev_rank(row: dict[str, Any]) -> int:
    return _SEV_RANK.get(str(row.get("severity") or "").strip().lower(), -1)


def _dedupe_combined_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse rows that share ``(cve_id, package_name, version)`` into
    one — keeping the highest-severity row's data and carrying over
    transitive metadata (``dependency_chain``, ``dependency_depth``,
    ``finding_source``, ``analysis_scope``, ``path_signature``) from
    sibling rows when the winner is missing them.

    Why: trivy_fs ships severity from NVD (high/critical) while
    nested_osv emits whatever OSV's normalised feed says (often
    medium). Risk-scoring downstream uses ``row.severity`` verbatim,
    so without this collapse the scored breakdown locks in the lower
    severity for any CVE that both passes find. The fields we merge
    from the loser are diagnostic-only — they help users see "this
    CVE arrived via the transitive path through bun.lock → astro →
    vite → rollup" without losing the higher-severity classification.

    Rows without a CVE id (misconfig, secret, typosquat) pass through
    unchanged.
    """
    if not rows:
        return rows
    out: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str, str], int] = {}  # key → index into `out`
    for r in rows:
        cve = (r.get("cve_id") or "").strip().upper()
        pkg = (r.get("package_name") or "").strip().lower()
        ver = str(r.get("affected_versions") or r.get("version") or "").strip()
        if not cve or not pkg:
            out.append(r)
            continue
        key = (cve, pkg, ver)
        if key not in by_key:
            by_key[key] = len(out)
            out.append(r)
            continue
        prev_idx = by_key[key]
        prev_row = out[prev_idx]
        # Pick the winner by severity rank.
        if _row_sev_rank(r) > _row_sev_rank(prev_row):
            winner, loser = r, prev_row
            out[prev_idx] = winner
        else:
            winner, loser = prev_row, r
        # Merge diagnostic fields from the loser when the winner lacks them.
        for fld in (
            "dependency_chain",
            "dependency_depth",
            "path_signature",
        ):
            if winner.get(fld) in (None, "", []) and loser.get(fld) not in (None, "", []):
                winner[fld] = loser[fld]
        # Preserve trivy_fs-style scope when the high-severity winner has
        # nothing better; never let a worse-severity row stamp its scope.
        for fld in ("analysis_scope", "finding_source"):
            if not winner.get(fld) and loser.get(fld):
                winner[fld] = loser[fld]
    return out


def _effective_triage_sla(project_doc: dict[str, Any] | None) -> int:
    """P-07: per-project override beats the global default. Global default
    is the DB-backed system_tuning value (env is its fallback)."""
    if project_doc:
        v = project_doc.get("triage_sla_seconds")
        if isinstance(v, (int, float)) and v > 0:
            return int(v)
    from app.system_tuning.service import get_effective_system_tuning_sync

    return int(get_effective_system_tuning_sync().triage_sla_seconds)


def _effective_sbom_sla(project_doc: dict[str, Any] | None) -> int:
    if project_doc:
        v = project_doc.get("sbom_sla_seconds")
        if isinstance(v, (int, float)) and v > 0:
            return int(v)
    from app.system_tuning.service import get_effective_system_tuning_sync

    return int(get_effective_system_tuning_sync().sbom_sla_seconds)


def _sla_fields(
    scan_doc: dict[str, Any],
    finished_at: datetime,
    project_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """FR-12: duration from scan creation through the terminal write + breach flag.

    Resolves the SLA via P-07 precedence: per-project override > global."""
    created = scan_doc.get("created_at")
    if not isinstance(created, datetime):
        return {}
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    dur = (finished_at - created).total_seconds()
    sla = _effective_triage_sla(project_doc)
    return {
        "triage_duration_sec": round(dur, 3),
        "triage_sla_seconds": sla,
        "triage_sla_breached": bool(dur > sla),
    }


class _StageTimer:
    """NFR P-02: accumulate per-stage wall-clock durations so the UI can surface
    'where did the 6 minutes go'. Stages are free-form strings chosen by the
    worker (clone, syft, trivy_fs, trivy_cdx, nested_osv, ghsa_enrich,
    reachability, findings_sync, crew_handoff).

    Concurrent stages (see `run_together`) accumulate wall-clock elapsed time
    each — so summing stage_durations will exceed triage_duration_sec when
    stages run in parallel. That's intended: the summary is about CPU cost per
    stage, not a gantt.
    """

    def __init__(self) -> None:
        self.durations: dict[str, float] = {}

    def add(self, name: str, seconds: float) -> None:
        self.durations[name] = round(self.durations.get(name, 0.0) + max(0.0, seconds), 3)

    async def timed(self, name: str, coro):
        start = datetime.now(timezone.utc)
        try:
            return await coro
        finally:
            self.add(name, (datetime.now(timezone.utc) - start).total_seconds())


async def _watch_cancel(db: Any, oid: ObjectId, event: threading.Event) -> None:
    """Poll Mongo and flip the thread-safe event as soon as the scan is cancelled.

    Set by either a cooperative cancel (`cancel_requested=True`) or a force cancel
    (API already flipped `status` to `cancelled`). The event is read by the
    subprocess runners to SIGKILL the child process group.
    """
    try:
        while not event.is_set():
            doc = await db.scans.find_one(
                {"_id": oid}, {"cancel_requested": 1, "status": 1}
            )
            if not doc:
                event.set()
                return
            if doc.get("cancel_requested") or doc.get("status") == "cancelled":
                event.set()
                return
            await asyncio.sleep(1.0)
    except asyncio.CancelledError:
        return


async def run_mass_scans(ctx: object, payload: str) -> None:
    """Run multiple pending scans sequentially (one completes before the next starts)."""
    del ctx
    try:
        data = json.loads(payload)
    except json.JSONDecodeError:
        return
    ids = data.get("scan_ids")
    if not isinstance(ids, list):
        return
    for raw in ids:
        if not isinstance(raw, str):
            continue
        await trigger_scan({}, raw)


async def trigger_scan(ctx: object, scan_id: str) -> None:
    del ctx
    client = AsyncIOMotorClient(settings.mongo_url)
    db = client[settings.mongo_db_name]
    work_root: Path | None = None
    oid: ObjectId | None = None
    cancel_event = threading.Event()
    watcher: asyncio.Task[None] | None = None
    stage_timer = _StageTimer()

    def raise_if_cancelled() -> None:
        if cancel_event.is_set():
            raise ScanCancelled()

    try:
        try:
            oid = ObjectId(scan_id)
        except Exception:
            return

        async def log_msg(message: str) -> None:
            assert oid is not None
            entry = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "message": message[:4000],
            }
            await db.scans.update_one({"_id": oid}, {"$push": {"agent_log": entry}})

        def decrypt_project_token(enc: str | None) -> str | None:
            if not enc or not settings.fernet_key:
                return None
            try:
                return Fernet(settings.fernet_key.encode()).decrypt(enc.encode("ascii")).decode(
                    "utf-8"
                )
            except (InvalidToken, ValueError, TypeError):
                return None

        now = datetime.now(timezone.utc)
        doc = await db.scans.find_one_and_update(
            {"_id": oid, "status": "pending"},
            {"$set": {"status": "running", "started_at": now}},
            return_document=ReturnDocument.AFTER,
        )
        if not doc:
            return

        watcher = asyncio.create_task(_watch_cancel(db, oid, cancel_event))

        pl = parse_pipeline(doc.get("pipeline"))
        sync_done = False

        pid = doc["project_id"]
        proj = await db.projects.find_one({"_id": pid})
        if not proj:
            raise RuntimeError("Project not found for scan")

        work_root = Path(f"/tmp/vw_scan_{scan_id}")
        sbom_path = work_root / "sbom.cdx.json"
        spdx_path = work_root / "sbom.spdx.json"
        trivy_path = work_root / "trivy.json"
        trivy_cdx_path = work_root / "trivy.sbom.cdx.json"
        clone_dir = work_root / "repo"
        work_root.mkdir(parents=True, exist_ok=True)

        sbom_backfilled_from_trivy = False
        shallow_clone = not pl.full_git_clone

        token = decrypt_project_token(proj.get("github_token_enc"))
        repo_url = proj.get("repo_url") or ""

        # Tier 2 #10: SBOM upload mode short-circuits the clone + Syft +
        # Trivy stages. The uploaded file IS the SBOM; the rest of the
        # pipeline (OSV, GHSA, risk, finding sync) runs unchanged.
        from_upload = bool(getattr(pl, "uploaded_sbom_path", None))

        raise_if_cancelled()
        if from_upload:
            await log_msg(
                f"SBOM upload mode — skipping clone / Syft / Trivy, using "
                f"{pl.uploaded_sbom_path}"
            )
            try:
                src = Path(pl.uploaded_sbom_path or "")
                if not src.is_file():
                    raise FileNotFoundError(f"uploaded SBOM not on disk: {src}")
                # Drop the upload at the canonical sbom_path so the rest of
                # the pipeline reads it like any locally-generated CDX.
                sbom_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, sbom_path)
                # Force-on transitive OSV — without a clone, that's the only
                # way to surface vulnerabilities for the uploaded components.
                pl = pl.model_copy(update={
                    "syft_enabled": False,
                    "trivy_fs_enabled": False,
                    "trivy_iac_enabled": False,
                    "trivy_secret_enabled": False,
                    "reachability_enabled": False,
                    "transitive_enabled": True,
                    "transitive_min_depth": 1,
                })
            except Exception as exc:  # noqa: BLE001
                raise RuntimeError(f"Could not stage uploaded SBOM: {exc}") from exc
        else:
            if pl.full_git_clone:
                await log_msg("Cloning repository (full history, single branch)...")
            else:
                await log_msg("Cloning repository (shallow, depth=1)...")
            try:

                def do_clone() -> None:
                    from app.scan_tools.clone import build_clone_url, run_git_clone

                    url = build_clone_url(repo_url, github_token=token)
                    run_git_clone(
                        url,
                        clone_dir,
                        shallow=shallow_clone,
                        is_cancelled=cancel_event.is_set,
                    )

                await stage_timer.timed("clone", asyncio.to_thread(do_clone))
            except CancelledSubprocess as exc:
                raise ScanCancelled() from exc
            except Exception as exc:  # noqa: BLE001
                err = str(exc)
                if isinstance(exc, subprocess.CalledProcessError):
                    err = (exc.stderr or exc.stdout or str(exc))[:2000]
                # Git asks for credentials interactively when GitHub returns 404 — there's
                # no tty in a worker, so the prompt fails. Translate to actionable text.
                if "could not read Username" in err or "Authentication failed" in err:
                    raise RuntimeError(
                        "Git clone failed: repository not found or access denied. "
                        "Verify the repo URL is correct and, if private, add a per-project "
                        "GitHub token (PUT /api/projects/{id} with `github_token`)."
                    ) from exc
                raise RuntimeError(f"Git clone failed: {err}") from exc

        raise_if_cancelled()

        from app.scan_tools.parsers import (
            count_severities,
            parse_cyclonedx_components,
            parse_trivy_findings,
            parse_trivy_misconfigs,
            parse_trivy_secrets,
        )
        from app.scan_tools.quality import assess_sbom_quality

        comps: list[dict] = []
        inserted_ids: list[ObjectId] = []
        raw_cdx: dict | None = None

        if pl.syft_enabled:
            if pl.spdx_enabled:
                await log_msg("Running Syft → CycloneDX + SPDX JSON...")
            else:
                await log_msg("Running Syft → CycloneDX JSON...")
            try:

                def do_syft() -> None:
                    from app.scan_tools.cli import run_syft

                    run_syft(
                        clone_dir,
                        sbom_path,
                        is_cancelled=cancel_event.is_set,
                        spdx_output=spdx_path if pl.spdx_enabled else None,
                    )

                await stage_timer.timed("syft", asyncio.to_thread(do_syft))
            except CancelledSubprocess as exc:
                raise ScanCancelled() from exc
            except Exception as exc:  # noqa: BLE001
                err = str(exc)
                if isinstance(exc, subprocess.CalledProcessError):
                    err = (exc.stderr or exc.stdout or str(exc))[:2000]
                raise RuntimeError(f"Syft failed: {err}") from exc
            raise_if_cancelled()

            comps = parse_cyclonedx_components(sbom_path, oid)
            try:
                raw_cdx = json.loads(sbom_path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                raw_cdx = None
            wq, qlevel = assess_sbom_quality(
                comps,
                raw_cdx if isinstance(raw_cdx, dict) else None,
                shallow_clone=shallow_clone,
            )
            await db.scans.update_one(
                {"_id": oid},
                {"$set": {"sbom_quality": {"level": qlevel, "warnings": wq}}},
            )

            if comps:
                ins = await db.sbom_components.insert_many(comps)
                inserted_ids = list(ins.inserted_ids)
            await log_msg(f"Stored {len(comps)} SBOM components (Syft).")
        elif from_upload:
            # SBOM upload mode (Tier 2 #10): parse the uploaded file as if
            # Syft had emitted it. The earlier `from_upload` block copied
            # the upload to `sbom_path`.
            comps = parse_cyclonedx_components(sbom_path, oid)
            try:
                raw_cdx = json.loads(sbom_path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                raw_cdx = None
            wq, qlevel = assess_sbom_quality(
                comps,
                raw_cdx if isinstance(raw_cdx, dict) else None,
                shallow_clone=False,
            )
            await db.scans.update_one(
                {"_id": oid},
                {"$set": {"sbom_quality": {"level": qlevel, "warnings": wq}}},
            )
            if comps:
                ins = await db.sbom_components.insert_many(comps)
                inserted_ids = list(ins.inserted_ids)
            await log_msg(
                f"Stored {len(comps)} SBOM components (uploaded CycloneDX)."
            )
        else:
            await log_msg("Syft skipped (disabled in scan pipeline).")
            await db.scans.update_one(
                {"_id": oid},
                {
                    "$set": {
                        "sbom_quality": {
                            "level": "warn",
                            "warnings": ["Syft was disabled for this scan; no SBOM components were stored."],
                        }
                    }
                },
            )

        if pl.trivy_fs_enabled and (not pl.syft_enabled or len(comps) == 0):
            raise_if_cancelled()
            if pl.syft_enabled:
                await log_msg("Trying Trivy CycloneDX to backfill SBOM (Syft had no components)...")
            else:
                await log_msg("Building SBOM from Trivy CycloneDX (Syft disabled)...")
            try:

                def do_trivy_cdx_sbom() -> None:
                    from app.scan_tools.cli import run_trivy_cyclonedx

                    run_trivy_cyclonedx(
                        clone_dir, trivy_cdx_path, is_cancelled=cancel_event.is_set
                    )

                await stage_timer.timed("trivy_cdx_sbom", asyncio.to_thread(do_trivy_cdx_sbom))
            except CancelledSubprocess as exc:
                raise ScanCancelled() from exc
            except Exception as exc:  # noqa: BLE001
                warn = str(exc)
                if isinstance(exc, subprocess.CalledProcessError):
                    warn = (exc.stderr or exc.stdout or str(exc))[:2000]
                await log_msg(f"Trivy CycloneDX (SBOM backfill) failed: {warn}")
            else:
                if trivy_cdx_path.is_file():
                    trivy_comps = parse_cyclonedx_components(trivy_cdx_path, oid)
                    if trivy_comps:
                        comps = trivy_comps
                        try:
                            raw_cdx = json.loads(
                                trivy_cdx_path.read_text(encoding="utf-8", errors="replace")
                            )
                        except (OSError, json.JSONDecodeError):
                            raw_cdx = None
                        lead: list[str] = []
                        if pl.syft_enabled:
                            lead.append(
                                "Syft reported 0 components; SBOM rows below are from Trivy CycloneDX."
                            )
                        else:
                            lead.append(
                                "SBOM rows are from Trivy CycloneDX (Syft was disabled for this scan)."
                            )
                        wq, qlevel = assess_sbom_quality(
                            comps,
                            raw_cdx if isinstance(raw_cdx, dict) else None,
                            shallow_clone=shallow_clone,
                        )
                        wq = lead + wq
                        ins = await db.sbom_components.insert_many(comps)
                        inserted_ids = list(ins.inserted_ids)
                        sbom_backfilled_from_trivy = True
                        await db.scans.update_one(
                            {"_id": oid},
                            {"$set": {"sbom_quality": {"level": qlevel, "warnings": wq}}},
                        )
                        await log_msg(f"Stored {len(comps)} SBOM components (Trivy CycloneDX backfill).")

        findings: list[dict] = []
        misconfig_rows: list[dict] = []
        secret_rows: list[dict] = []
        if pl.trivy_fs_enabled:
            raise_if_cancelled()
            # Tier 1 #2: misconfig + secret share the same fs walk via
            # `--scanners vuln,misconfig,secret`. Single subprocess; the
            # parsers split the JSON `Results[]` into typed rows.
            scanners = ["vuln"]
            if pl.trivy_iac_enabled:
                scanners.append("misconfig")
            if pl.trivy_secret_enabled:
                scanners.append("secret")
            try:

                def do_trivy() -> None:
                    from app.scan_tools.cli import run_trivy_fs

                    run_trivy_fs(
                        clone_dir,
                        trivy_path,
                        is_cancelled=cancel_event.is_set,
                        scanners=scanners,
                    )

                await log_msg(
                    f"Running Trivy (filesystem scan; scanners={','.join(scanners)})..."
                )
                await stage_timer.timed("trivy_fs", asyncio.to_thread(do_trivy))
                findings = parse_trivy_findings(trivy_path, oid, comps, inserted_ids)
                await log_msg(f"Trivy reported {len(findings)} vulnerability rows.")
                if pl.trivy_iac_enabled:
                    misconfig_rows = parse_trivy_misconfigs(trivy_path, oid)
                    await log_msg(f"Trivy reported {len(misconfig_rows)} misconfiguration row(s).")
                if pl.trivy_secret_enabled:
                    secret_rows = parse_trivy_secrets(trivy_path, oid)
                    await log_msg(f"Trivy reported {len(secret_rows)} secret row(s).")
            except CancelledSubprocess as exc:
                raise ScanCancelled() from exc
            except Exception as exc:  # noqa: BLE001
                warn = str(exc)
                if isinstance(exc, subprocess.CalledProcessError):
                    warn = (exc.stderr or exc.stdout or str(exc))[:2000]
                await log_msg(
                    f"Trivy did not complete (scan continues without Trivy findings): {warn}"
                )
        else:
            await log_msg("Trivy skipped (disabled in scan pipeline).")

        # Tier 5 #24: container-image scanning. Independent of trivy_fs —
        # an image scan still works even if the repo has no source-tree
        # manifests (think: Dockerfile-only repos that pull pre-built
        # base images).
        image_rows: list[dict] = []
        slsa_per_image: list[dict] = []
        if pl.trivy_image_enabled and not from_upload and clone_dir.is_dir():
            try:
                from app.scan_tools.image_refs import find_image_refs
                from app.scan_tools.parsers import parse_trivy_image
                from app.scan_tools.slsa import (
                    check_image_attestations,
                    cosign_available,
                )

                refs = await asyncio.to_thread(find_image_refs, clone_dir)
                refs = refs[: int(pl.trivy_image_max_refs)]
                if not refs:
                    await log_msg(
                        "Image scan: no Dockerfile FROM / image: refs found; skipping."
                    )
                else:
                    await log_msg(
                        f"Image scan: discovered {len(refs)} ref(s) "
                        f"(capped by trivy_image_max_refs)."
                    )
                    cosign_present = cosign_available()
                    for ref in refs:
                        raise_if_cancelled()
                        out_path = work_root / f"trivy_image_{abs(hash(ref))}.json"
                        try:

                            def do_image_scan(
                                _ref: str = ref,
                                _out: "Path" = out_path,
                            ) -> None:
                                from app.scan_tools.cli import run_trivy_image

                                run_trivy_image(_ref, _out, is_cancelled=cancel_event.is_set)

                            await stage_timer.timed(
                                "trivy_image", asyncio.to_thread(do_image_scan)
                            )
                            rows = parse_trivy_image(out_path, oid, ref)
                            image_rows.extend(rows)
                            await log_msg(
                                f"Image {ref}: {len(rows)} vulnerability row(s)."
                            )
                        except CancelledSubprocess as exc:
                            raise ScanCancelled() from exc
                        except Exception as exc:  # noqa: BLE001
                            err = str(exc)
                            if isinstance(exc, subprocess.CalledProcessError):
                                err = (exc.stderr or exc.stdout or str(exc))[:1500]
                            await log_msg(
                                f"Image scan for {ref} failed (continuing): {err}"
                            )
                        # Tier 5 #21 — SLSA / sigstore surface. Best-effort
                        # via cosign; if not installed we record one
                        # tool_missing entry per image without forking.
                        try:
                            if cosign_present:
                                slsa = await asyncio.to_thread(
                                    check_image_attestations, ref
                                )
                            else:
                                slsa = {
                                    "checked": False,
                                    "error": "cosign binary not on PATH",
                                }
                        except Exception as exc:  # noqa: BLE001
                            slsa = {"checked": False, "error": str(exc)[:200]}
                        slsa["image"] = ref
                        slsa_per_image.append(slsa)
            except Exception as exc:  # noqa: BLE001
                await log_msg(f"Image scan stage failed: {exc!s}"[:1500])
        elif pl.trivy_image_enabled and from_upload:
            await log_msg(
                "Image scan skipped — incompatible with SBOM-upload mode (no clone)."
            )

        # Tier 5 #21: stamp the rolled-up SLSA / sigstore status onto
        # the scan doc so the UI can render it without re-deriving.
        if slsa_per_image:
            from app.scan_tools.slsa import summarise_for_scan

            await db.scans.update_one(
                {"_id": oid},
                {"$set": {"slsa_attestations": summarise_for_scan(slsa_per_image)}},
            )

        trans_rows: list[dict] = []
        if pl.transitive_enabled and (pl.syft_enabled or pl.trivy_fs_enabled):
            raise_if_cancelled()
            from app.scan_tools.transitive_osv import (
                build_transitive_osv_rows,
                cdx_has_dependency_edges,
            )

            cdx_for_nested: Path | None = None
            graph_source = ""

            if pl.syft_enabled and sbom_path.is_file() and cdx_has_dependency_edges(sbom_path):
                cdx_for_nested = sbom_path
                graph_source = "Syft CycloneDX"
            elif pl.trivy_fs_enabled:
                if not trivy_cdx_path.is_file():
                    await log_msg(
                        "Syft SBOM has no dependency graph (or Syft off). "
                        "Trying Trivy CycloneDX for nested OSV…"
                    )
                    try:

                        def do_trivy_cdx() -> None:
                            from app.scan_tools.cli import run_trivy_cyclonedx

                            run_trivy_cyclonedx(
                                clone_dir,
                                trivy_cdx_path,
                                is_cancelled=cancel_event.is_set,
                            )

                        await stage_timer.timed(
                            "trivy_cdx_nested", asyncio.to_thread(do_trivy_cdx)
                        )
                    except CancelledSubprocess as exc:
                        raise ScanCancelled() from exc
                    except Exception as exc:  # noqa: BLE001
                        warn = str(exc)
                        if isinstance(exc, subprocess.CalledProcessError):
                            warn = (exc.stderr or exc.stdout or str(exc))[:2000]
                        await log_msg(f"Trivy CycloneDX (nested) failed: {warn}")
                else:
                    await log_msg("Reusing Trivy CycloneDX from SBOM step for nested OSV check.")

                if trivy_cdx_path.is_file() and cdx_has_dependency_edges(trivy_cdx_path):
                    cdx_for_nested = trivy_cdx_path
                    graph_source = "Trivy CycloneDX"
                elif pl.syft_enabled and sbom_path.is_file():
                    await log_msg(
                        "Nested OSV: Trivy CycloneDX also has no dependency edges. "
                        "Commit lockfiles (e.g. package-lock.json) or ensure manifests are discoverable."
                    )

            if cdx_for_nested is not None:
                await log_msg(
                    f"Nested dependency scan (OSV) via {graph_source}, "
                    f"depth {pl.transitive_min_depth}–{pl.transitive_max_depth}..."
                )
                try:
                    ref_to_oid: dict[str, ObjectId] = {}
                    for cdoc, comp_id in zip(comps, inserted_ids):
                        br = cdoc.get("bom_ref")
                        if br:
                            ref_to_oid[str(br).strip()] = comp_id
                        pu = cdoc.get("purl")
                        if pu:
                            ref_to_oid[str(pu).strip()] = comp_id

                    osv_started = datetime.now(timezone.utc)
                    from app.system_tuning.service import get_effective_system_tuning_sync as _st

                    trans_rows = build_transitive_osv_rows(
                        cdx_path=cdx_for_nested,
                        scan_id=oid,
                        ref_to_component_oid=ref_to_oid,
                        transitive_min_depth=pl.transitive_min_depth,
                        transitive_max_depth=pl.transitive_max_depth,
                        max_nodes=pl.max_transitive_nodes,
                        deadline_sec=int(_st().transitive_deadline_sec),
                    )
                    stage_timer.add(
                        "nested_osv",
                        (datetime.now(timezone.utc) - osv_started).total_seconds(),
                    )
                    await log_msg(f"Nested OSV pass produced {len(trans_rows)} vulnerability rows.")
                except Exception as exc:  # noqa: BLE001
                    await log_msg(f"Nested OSV pass failed (continuing): {exc!s}"[:2000])
            else:
                if not pl.trivy_fs_enabled and pl.syft_enabled:
                    await log_msg(
                        "Nested OSV skipped: Syft SBOM has no dependency graph. "
                        "Enable Trivy in the pipeline — we use Trivy CycloneDX as a fallback when Syft has no edges."
                    )
                else:
                    await log_msg(
                        "Nested OSV skipped: neither Syft nor Trivy produced a CycloneDX file with dependency edges. "
                        "Commit lockfiles (npm, Go, Maven, etc.) so tools can resolve transitive packages."
                    )

        # Tier 5 #22: typo-squat / starjacking heuristics over the
        # persisted components. Pure CPU pass against a curated
        # popular-package list — no network, no scanner subprocess.
        typosquat_rows: list[dict] = []
        if pl.typosquat_enabled and comps:
            try:
                from app.scan_tools.typosquat import detect_typosquat_findings

                # Fold the inserted_ids back so the downstream
                # finding-sync can link to the right component.
                comps_for_check: list[dict] = []
                for idx, c in enumerate(comps):
                    enriched = dict(c)
                    if idx < len(inserted_ids):
                        enriched["_id"] = inserted_ids[idx]
                    comps_for_check.append(enriched)
                typosquat_rows = detect_typosquat_findings(
                    comps_for_check, oid, pid
                )
                if typosquat_rows:
                    await log_msg(
                        f"Typo-squat heuristic flagged {len(typosquat_rows)} "
                        f"component(s)."
                    )
            except Exception as exc:  # noqa: BLE001 — must not break the pipeline
                await log_msg(f"Typo-squat heuristic skipped: {exc!s}"[:1500])

        combined_rows = (
            findings
            + trans_rows
            + misconfig_rows
            + secret_rows
            + image_rows
            + typosquat_rows
        )

        # Dedupe: a CVE that's flagged by both the trivy_fs pass and the
        # nested_osv pass arrives as TWO rows with the same (cve, pkg,
        # version) key but different severity / chain metadata. Without
        # this collapse, risk_enrich (next stage) scores both and
        # finding_sync silently downgrades the master to the lower-
        # severity row's risk_score. Keep the worst-severity row,
        # carry over dependency_chain / depth / sources from siblings.
        combined_rows = _dedupe_combined_rows(combined_rows)

        raise_if_cancelled()

        # NFR P-03: run GHSA enrichment (HTTP-bound) and reachability (CPU-bound
        # over local files) concurrently. Each mutates a disjoint set of keys on
        # combined_rows: GHSA writes ghsa_id/vendor_advisory_url/fixed_version;
        # reachability writes `reachability`. No shared-row lock needed because
        # each is single-pass and keys do not overlap.
        async def _do_ghsa() -> None:
            if not combined_rows:
                return
            try:
                from app.scan_tools.vendor_advisories import enrich_with_vendor_advisories

                touched = await asyncio.to_thread(
                    enrich_with_vendor_advisories, combined_rows
                )
                await log_msg(f"GHSA enrichment touched {touched} finding row(s).")
            except Exception as exc:  # noqa: BLE001
                await log_msg(f"GHSA enrichment skipped: {exc!s}"[:1500])

        async def _do_reach() -> None:
            if not (combined_rows and pl.reachability_enabled and clone_dir.is_dir()):
                return
            try:
                from app.scan_tools.reachability import classify_reachability

                touched_r = await asyncio.to_thread(
                    classify_reachability,
                    repo_root=clone_dir,
                    rows=combined_rows,
                    components=comps,
                )
                await log_msg(f"Reachability pass classified {touched_r} finding row(s).")
            except Exception as exc:  # noqa: BLE001
                await log_msg(f"Reachability pass skipped: {exc!s}"[:1500])

        if pl.stages_parallel:
            await stage_timer.timed(
                "enrich_parallel",
                asyncio.gather(_do_ghsa(), _do_reach()),
            )
        else:
            await stage_timer.timed("ghsa_enrich", _do_ghsa())
            await stage_timer.timed("reachability", _do_reach())

        # Tier 1 #1 (PR2): EPSS + CISA KEV + composite risk score. Runs after
        # GHSA + reachability so the scorer has the final reachability value.
        # Reads from epss_cache / kev_cache (PR1) — no live HTTP per finding.
        async def _do_risk() -> None:
            if not combined_rows:
                return
            try:
                from app.scan_tools.risk import enrich_with_risk_score
                from app.system_tuning.service import (
                    get_effective_system_tuning_async,
                )

                cfg = await get_effective_system_tuning_async()
                touched_r = await enrich_with_risk_score(
                    combined_rows, db=db, project_doc=proj, cfg=cfg
                )
                await log_msg(f"Risk scoring covered {touched_r} finding row(s).")
            except Exception as exc:  # noqa: BLE001 — must not break the pipeline
                await log_msg(f"Risk scoring skipped: {exc!s}"[:1500])

        await stage_timer.timed("risk_enrich", _do_risk())

        from app.findings.finding_sync import sync_findings_for_scan

        await stage_timer.timed(
            "findings_sync",
            sync_findings_for_scan(
                db, project_id=pid, scan_id=oid, trivy_rows=combined_rows
            ),
        )
        sync_done = True

        # P-10: dedupe the per-scan counters by `dedupe_key` so the headline
        # number on the scan matches what triage / agents / UI actually operate on.
        # Trivy emits one row per manifest (package.json + package-lock.json);
        # those collapse to one master finding, so `len(combined_rows)` double-
        # counts. Group over the just-synced scan_findings rows to get the truth.
        sev_pipeline = [
            {"$match": {"scan_id": oid}},
            {"$group": {"_id": "$dedupe_key", "sev": {"$first": "$severity"}}},
            {"$group": {"_id": "$sev", "c": {"$sum": 1}}},
        ]
        sev_buckets: dict[str, int] = {
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0
        }
        async for row in db.scan_findings.aggregate(sev_pipeline):
            k = str(row.get("_id") or "").lower()
            if k in sev_buckets:
                sev_buckets[k] += int(row.get("c", 0))
        deduped_total = sum(sev_buckets.values())

        # nested_finding_count also gets deduped — collapse nested_osv rows by key.
        nested_pipeline = [
            {"$match": {"scan_id": oid, "finding_source": "nested_osv"}},
            {"$group": {"_id": "$dedupe_key"}},
            {"$count": "c"},
        ]
        nested_unique = 0
        async for row in db.scan_findings.aggregate(nested_pipeline):
            nested_unique = int(row.get("c", 0))

        if pl.syft_enabled:
            sbom_rel = (
                f"syft(empty)+trivy+cyclonedx:{trivy_cdx_path.name}"
                if sbom_backfilled_from_trivy
                else f"syft+cyclonedx:{sbom_path.name}"
            )
        elif sbom_backfilled_from_trivy:
            sbom_rel = f"trivy+cyclonedx:{trivy_cdx_path.name}"
        else:
            sbom_rel = None
        sbom_spdx_rel: str | None = None
        if pl.syft_enabled and pl.spdx_enabled and spdx_path.is_file():
            sbom_spdx_rel = f"syft+spdx:{spdx_path.name}"
        await db.scans.update_one(
            {"_id": oid},
            {
                "$set": {
                    "sbom_path": sbom_rel,
                    "sbom_spdx_path": sbom_spdx_rel,
                    "total_components": len(comps),
                    "total_findings": deduped_total,
                    # Raw Trivy row count kept available for diagnostics.
                    "total_findings_raw": len(combined_rows),
                    "nested_finding_count": nested_unique,
                    "critical_count": sev_buckets["critical"],
                    "high_count": sev_buckets["high"],
                    "medium_count": sev_buckets["medium"],
                    "low_count": sev_buckets["low"] + sev_buckets["info"],
                }
            },
        )

        llm_doc = await db.llm_settings.find_one({"_id": LLM_DOC_ID})
        merged_settings = apply_llm_overrides(settings, llm_doc)

        raise_if_cancelled()

        # Update interim counts so the UI/dashboard isn't stale while the Crew runs.
        # P-10: deduped severity counters from scan_findings grouped by dedupe_key.
        interim_pipeline = [
            {"$match": {"scan_id": oid}},
            {"$group": {"_id": "$dedupe_key", "sev": {"$first": "$severity"}}},
            {"$group": {"_id": "$sev", "c": {"$sum": 1}}},
        ]
        interim_buckets = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        async for _r in db.scan_findings.aggregate(interim_pipeline):
            _k = str(_r.get("_id") or "").lower()
            if _k in interim_buckets:
                interim_buckets[_k] += int(_r.get("c", 0))
        n_comp = await db.sbom_components.count_documents({"scan_id": oid})
        n_find = sum(interim_buckets.values())
        n_crit = interim_buckets["critical"]
        n_high = interim_buckets["high"]
        n_med = interim_buckets["medium"]
        n_low = interim_buckets["low"]
        n_info = interim_buckets["info"]
        # NFR P-02: SBOM-step SLA = clone + syft + trivy_cdx_sbom (excludes vuln scan).
        # P-07: per-project override beats global default.
        sbom_dur = sum(
            stage_timer.durations.get(k, 0.0)
            for k in ("clone", "syft", "trivy_cdx_sbom")
        )
        proj_sla_doc = await db.projects.find_one({"_id": pid}, {"sbom_sla_seconds": 1})
        sbom_sla = _effective_sbom_sla(proj_sla_doc)
        await db.scans.update_one(
            {"_id": oid},
            {
                "$set": {
                    "total_components": n_comp,
                    "total_findings": n_find,
                    "critical_count": n_crit,
                    "high_count": n_high,
                    "medium_count": n_med,
                    "low_count": n_low + n_info,
                    "stage_durations": dict(stage_timer.durations),
                    "sbom_duration_sec": round(sbom_dur, 3),
                    "sbom_sla_seconds": sbom_sla,
                    "sbom_sla_breached": bool(sbom_dur > sbom_sla),
                }
            },
        )
        await db.projects.update_one(
            {"_id": pid},
            {"$set": {"last_scan_id": oid, "updated_at": datetime.now(timezone.utc)}},
        )

        # Crew dispatch — broker (FR-13) or in-process fallback.
        # Workspace-wide enable now lives on system_tuning (DB-overridable);
        # per-scan pipeline.crew_enabled is the request-level override.
        from app.system_tuning.service import get_effective_system_tuning_sync as _crew_enabled_eff

        crew_workspace_enabled = bool(_crew_enabled_eff().crew_enabled)
        crew_handoff = False
        if crew_workspace_enabled and pl.crew_enabled:
            if settings.crew_use_broker:
                await log_msg(
                    "Crew dispatch (broker): enqueueing scanner agent job; remaining "
                    "agents will run in chained worker jobs."
                )
                try:
                    pool = await get_arq_pool()
                    await pool.enqueue_job("agent_scanner_job", scan_id)
                    crew_handoff = True
                except Exception as exc:  # noqa: BLE001
                    await log_msg(
                        f"Broker enqueue failed; falling back to in-process Crew: {exc!s}"[:1500]
                    )
            if not crew_handoff:
                await log_msg(
                    "Starting in-process CrewAI pipeline (scanner → classifier → policy → remediation)..."
                )
                try:

                    def do_crew() -> None:
                        from app.agents.crew import run_scan_crew

                        run_scan_crew(scan_id, merged_settings)

                    await asyncio.to_thread(do_crew)
                except Exception as crew_exc:  # noqa: BLE001
                    await log_msg(f"CrewAI error (continuing): {crew_exc!s}"[:2000])
        elif crew_workspace_enabled and not pl.crew_enabled:
            await log_msg("CrewAI skipped (disabled in scan pipeline).")

        raise_if_cancelled()

        if crew_handoff:
            # Broker mode: agent chain owns the terminal write (status=completed +
            # SLA fields) when remediation finishes. Leave status=running here.
            await log_msg(
                "Scanner-side pipeline finished; Crew chain runs asynchronously."
            )
            return

        # In-process Crew already returned — finalize the scan ourselves.
        now = datetime.now(timezone.utc)
        project_doc = await db.projects.find_one({"_id": pid})
        sla = _sla_fields(doc, now, project_doc)
        # Roll the interim stage_durations forward with any additional crew time.
        stage_timer.add(
            "crew_inproc",
            stage_timer.durations.get("crew_inproc", 0.0),
        )
        # P-10: deduped counters for in-process crew terminal write.
        inproc_pipeline = [
            {"$match": {"scan_id": oid}},
            {"$group": {"_id": "$dedupe_key", "sev": {"$first": "$severity"}}},
            {"$group": {"_id": "$sev", "c": {"$sum": 1}}},
        ]
        inproc_buckets = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        async for _r in db.scan_findings.aggregate(inproc_pipeline):
            _k = str(_r.get("_id") or "").lower()
            if _k in inproc_buckets:
                inproc_buckets[_k] += int(_r.get("c", 0))
        n_comp = await db.sbom_components.count_documents({"scan_id": oid})
        n_find = sum(inproc_buckets.values())
        n_crit = inproc_buckets["critical"]
        n_high = inproc_buckets["high"]
        n_med = inproc_buckets["medium"]
        n_low = inproc_buckets["low"]
        n_info = inproc_buckets["info"]
        await db.scans.update_one(
            {"_id": oid},
            {
                "$set": {
                    "status": "completed",
                    "completed_at": now,
                    "total_components": n_comp,
                    "total_findings": n_find,
                    "critical_count": n_crit,
                    "high_count": n_high,
                    "medium_count": n_med,
                    "low_count": n_low + n_info,
                    "stage_durations": dict(stage_timer.durations),
                    **sla,
                }
            },
        )
        await db.projects.update_one(
            {"_id": pid},
            {"$set": {"last_scan_id": oid, "updated_at": now}},
        )
        if sla.get("triage_sla_breached"):
            await log_msg(
                f"Scan completed — SLA BREACH: triage took "
                f"{sla['triage_duration_sec']}s (limit {sla['triage_sla_seconds']}s)."
            )
            # P-01: fire webhook (best-effort).
            try:
                from app.alerts import emit_sla_breach_alert_sync

                scan_doc = await db.scans.find_one({"_id": oid})
                proj = await db.projects.find_one({"_id": pid})
                ok = await asyncio.to_thread(
                    emit_sla_breach_alert_sync, scan_doc or {}, proj
                )
                if ok:
                    await log_msg("SLA breach alert delivered.")
            except Exception as exc:  # noqa: BLE001
                await log_msg(f"SLA breach alert error (ignored): {exc!s}"[:500])
        else:
            await log_msg(
                f"Scan completed in {sla.get('triage_duration_sec')}s "
                f"(SLA {sla.get('triage_sla_seconds')}s)."
            )
    except ScanCancelled:
        if oid is None:
            pass
        else:
            now = datetime.now(timezone.utc)
            if not sync_done:
                await db.sbom_components.delete_many({"scan_id": oid})
                cur_doc = await db.scans.find_one({"_id": oid}, {"created_at": 1, "project_id": 1}) or {}
                _proj = await db.projects.find_one({"_id": cur_doc.get("project_id")}) if cur_doc.get("project_id") else None
                sla = _sla_fields(cur_doc, now, _proj)
                await db.scans.update_one(
                    {"_id": oid},
                    {
                        "$set": {
                            "status": "cancelled",
                            "completed_at": now,
                            "error_message": "Cancelled by user during scan.",
                            "total_components": 0,
                            "total_findings": 0,
                            "nested_finding_count": 0,
                            "critical_count": 0,
                            "high_count": 0,
                            "medium_count": 0,
                            "low_count": 0,
                            "cancel_requested": False,
                            **sla,
                        }
                    },
                )
                try:
                    entry = {
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "message": "Scan cancelled — partial data discarded.",
                    }
                    await db.scans.update_one({"_id": oid}, {"$push": {"agent_log": entry}})
                except Exception:
                    pass
            else:
                n_comp = await db.sbom_components.count_documents({"scan_id": oid})
                n_find = await db.scan_findings.count_documents({"scan_id": oid})
                n_crit = await db.scan_findings.count_documents(
                    {"scan_id": oid, "severity": "critical"}
                )
                n_high = await db.scan_findings.count_documents({"scan_id": oid, "severity": "high"})
                n_med = await db.scan_findings.count_documents({"scan_id": oid, "severity": "medium"})
                n_low = await db.scan_findings.count_documents({"scan_id": oid, "severity": "low"})
                n_info = await db.scan_findings.count_documents({"scan_id": oid, "severity": "info"})
                cur_doc = await db.scans.find_one({"_id": oid}, {"created_at": 1, "project_id": 1}) or {}
                _proj = await db.projects.find_one({"_id": cur_doc.get("project_id")}) if cur_doc.get("project_id") else None
                sla = _sla_fields(cur_doc, now, _proj)
                await db.scans.update_one(
                    {"_id": oid},
                    {
                        "$set": {
                            "status": "cancelled",
                            "completed_at": now,
                            "error_message": "Cancelled before Crew — scanner results retained.",
                            "total_components": n_comp,
                            "total_findings": n_find,
                            "critical_count": n_crit,
                            "high_count": n_high,
                            "medium_count": n_med,
                            "low_count": n_low + n_info,
                            "cancel_requested": False,
                            **sla,
                        }
                    },
                )
                await db.projects.update_one(
                    {"_id": pid},
                    {"$set": {"last_scan_id": oid, "updated_at": now}},
                )
                try:
                    entry = {
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "message": "Scan cancelled — Crew skipped; findings from scanners are stored.",
                    }
                    await db.scans.update_one({"_id": oid}, {"$push": {"agent_log": entry}})
                except Exception:
                    pass
    except Exception as exc:  # noqa: BLE001
        if oid is not None:
            err_text = str(exc)[:2000]
            now_fail = datetime.now(timezone.utc)
            cur_doc = await db.scans.find_one({"_id": oid}, {"created_at": 1, "project_id": 1}) or {}
            _proj = await db.projects.find_one({"_id": cur_doc.get("project_id")}) if cur_doc.get("project_id") else None
            sla = _sla_fields(cur_doc, now_fail, _proj)
            await db.scans.update_one(
                {"_id": oid},
                {
                    "$set": {
                        "status": "failed",
                        "completed_at": now_fail,
                        "error_message": err_text,
                        **sla,
                    }
                },
            )
            try:
                entry = {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "message": f"Scan failed: {err_text}"[:4000],
                }
                await db.scans.update_one({"_id": oid}, {"$push": {"agent_log": entry}})
            except Exception:
                pass
    except BaseException as exc:
        # ARQ raises asyncio.CancelledError / TimeoutError on job timeout — those
        # inherit from BaseException and are NOT caught by `except Exception`.
        # Without this branch the scan would stay `running` forever as a zombie.
        if oid is not None:
            err_text = f"Worker aborted: {type(exc).__name__}"
            await db.scans.update_one(
                {"_id": oid},
                {
                    "$set": {
                        "status": "failed",
                        "completed_at": datetime.now(timezone.utc),
                        "error_message": err_text,
                    }
                },
            )
        raise
    finally:
        cancel_event.set()
        if watcher is not None:
            watcher.cancel()
            try:
                await watcher
            except (asyncio.CancelledError, Exception):
                pass
        if work_root is not None:
            try:

                def rm() -> None:
                    shutil.rmtree(work_root, ignore_errors=True)

                await asyncio.to_thread(rm)
            except Exception:
                pass
        client.close()


async def _sweep_zombie_scans(ctx: object) -> None:
    """Boot hook: mark scans abandoned by SIGKILL'd / restarted workers as failed.

    Without this, a `running`/`pending` scan whose worker was SIGKILL'd (container
    restart, OOM, host crash) sits in DB forever — the in-process `BaseException`
    handler can't run if the process is dead.
    """
    del ctx
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=settings.zombie_scan_max_age_sec)
    client = AsyncIOMotorClient(settings.mongo_url)
    try:
        db = client[settings.mongo_db_name]
        res = await db.scans.update_many(
            {
                "status": {"$in": ["running", "pending"]},
                "created_at": {"$lt": cutoff},
            },
            {
                "$set": {
                    "status": "failed",
                    "completed_at": datetime.now(timezone.utc),
                    "error_message": (
                        "Worker abandoned the scan (likely killed mid-run or "
                        "container restarted). Marked failed by boot-time sweep."
                    ),
                    "cancel_requested": False,
                }
            },
        )
        if res.modified_count:
            print(f"[startup] zombie sweep: marked {res.modified_count} stale scan(s) as failed")
    finally:
        client.close()


async def _on_startup(ctx: object) -> None:
    """Composite startup hook: zombie sweep + EPSS/KEV cold-start refresh."""
    await _sweep_zombie_scans(ctx)
    try:
        await bootstrap_risk_feeds_if_empty()
    except Exception as exc:  # noqa: BLE001 — feed must not block worker boot
        print(f"[startup] risk_intel bootstrap skipped: {exc!s}"[:500])


def _scheduler_minutes() -> set[int]:
    """Build the {0, k, 2k, ...} minute set ARQ cron expects (60 max)."""
    step = max(1, min(60, settings.scheduler_tick_minutes))
    return {m for m in range(0, 60, step)}


def _cron_minutes(step_minutes: int) -> set[int]:
    step = max(1, min(60, step_minutes))
    return {m for m in range(0, 60, step)}


class WorkerSettings:
    redis_settings = arq_redis_settings()
    functions = [
        trigger_scan,
        run_mass_scans,
        # FR-13 broker-decoupled CrewAI: each agent runs in its own ARQ worker
        # job, chained via Redis. The previous step persists `output_excerpt` on
        # `scans.agent_pipeline_steps` and the next step prepends it to the prompt.
        agent_scanner_job,
        agent_classifier_job,
        agent_policy_job,
        agent_remediation_job,
        # FR-09 PR CI gate: self-rescheduling job that polls GitHub, records CI
        # state on the finding, and auto-merges when all three opt-in flags are set.
        pr_ci_wait_job,
        # Tier 1 #1 (PR2): one-shot backfill of EPSS / KEV / risk_score onto
        # historical findings. Triggered by `POST /api/internal/backfill-risk-scores`.
        backfill_risk_scores_job,
        # Tier 2 #6: webhook fan-out with retry + HMAC.
        deliver_webhook,
        # Tier 2 #9: GitHub Issues / Jira / Linear issue creation.
        create_tracker_issue,
    ]
    on_startup = _on_startup
    max_jobs = settings.worker_max_jobs
    # ARQ default is 300s. A full scan (clone + Syft + Trivy + nested OSV + Crew)
    # routinely exceeds that; the configured timeout below covers worst cases on
    # large repos. Override with `WORKER_JOB_TIMEOUT_SEC` (see app.config).
    job_timeout = settings.worker_job_timeout_sec
    # Don't auto-retry — a re-run after timeout would just hit our `find_one_and_update`
    # status=pending guard and return immediately, looking like silent success.
    max_tries = 1
    # FR-01 continuous monitoring: scheduler tick. ARQ runs this on every worker
    # but takes a Redis lock so only one instance fires per minute boundary.
    cron_jobs = [
        cron(
            auto_trigger_scheduled_scans,
            minute=_scheduler_minutes(),
            unique=True,
            run_at_startup=False,
        ),
        # PR-state sweep: pick up external merges / closes the CI-gate job missed.
        cron(
            pr_state_sweep_job,
            minute=_cron_minutes(settings.pr_state_sweep_tick_minutes),
            unique=True,
            run_at_startup=False,
        ),
        # Auto-merge agent: project-toggled, respects infra kill-switch.
        cron(
            auto_merge_agent_sweep,
            minute=_cron_minutes(settings.auto_merge_agent_tick_minutes),
            unique=True,
            run_at_startup=False,
        ),
        # EPSS + CISA KEV refresh — daily at 02:17 UTC. Single fixed time
        # (not a tick) because the upstream feeds publish once a day; more
        # frequent polling would just burn the upstream and get the same
        # rows back. `unique=True` keeps multiple workers from racing.
        cron(
            refresh_risk_feeds,
            hour={2},
            minute={17},
            unique=True,
            run_at_startup=False,
        ),
        # Tier 5 #20: drift detection runs ~30 min after the refresh.
        # Walks the latest cache against existing findings and fires
        # `finding.kev_matched` / `finding.epss_spike` events on any
        # transitions — the existing webhook bus + issue-tracker hooks
        # then route the alert to Slack / Jira / etc. without extra
        # plumbing.
        cron(
            detect_risk_drift,
            hour={2},
            minute={47},
            unique=True,
            run_at_startup=False,
        ),
        # Tier 4 #18: weekly executive report — Mondays 09:00 UTC.
        # Monthly variant also fires on the 1st (handled inside the
        # function so we don't need a second cron).
        cron(
            generate_scheduled_reports,
            weekday=0,
            hour={9},
            minute={0},
            unique=True,
            run_at_startup=False,
        ),
        # Track H2: weekly compliance-coverage trajectory snapshot —
        # Mondays 09:30 UTC (right after the executive report cron, so
        # the workspace state is consistent across both reports).
        cron(
            compliance_trajectory_snapshot_job,
            weekday=0,
            hour={9},
            minute={30},
            unique=True,
            run_at_startup=False,
        ),
        # Tier 3 #15a: bidirectional issue-tracker sync. Polls every
        # 15 minutes; per-link calls are skipped once we've recorded
        # a terminal close, so steady-state cost stays bounded by
        # incoming new tracker links.
        cron(
            poll_tracker_links,
            minute=_cron_minutes(15),
            unique=True,
            run_at_startup=False,
        ),
    ]
