"""Transitive dependency vulnerability pass: CycloneDX graph + OSV (not Trivy-on-disk)."""

from __future__ import annotations

import json
import time
from collections import deque
from pathlib import Path
from typing import Any

from bson import ObjectId

from app.agents.tools.osv_tool import osv_query_package_version
from app.scan_tools.pkg_name import full_package_name


def cdx_has_dependency_edges(cdx_path: Path) -> bool:
    """True if CycloneDX has at least one dependency block with non-empty dependsOn."""
    try:
        raw = json.loads(cdx_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return False
    deps = raw.get("dependencies")
    if not isinstance(deps, list):
        return False
    for block in deps:
        if not isinstance(block, dict):
            continue
        d_on = block.get("dependsOn")
        if isinstance(d_on, list) and len(d_on) > 0:
            return True
    return False


def _purl_ecosystem(purl: str | None) -> str | None:
    """Map pkg: PURL type to OSV ecosystem name."""
    if not purl or not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    rest = purl[4:]
    typ = rest.split("/")[0].split("@")[0].lower() if rest else ""
    # Syft / CycloneDX common types
    mapping = {
        "npm": "npm",
        "pypi": "PyPI",
        "cargo": "crates.io",
        "golang": "Go",
        "deb": "Debian",
        "rpm": "RPM",
        "maven": "Maven",
        "composer": "Packagist",
        "gem": "RubyGems",
        "nuget": "NuGet",
        "apk": "Alpine",
    }
    return mapping.get(typ)


def _cve_from_osv_vuln(v: dict[str, Any]) -> str | None:
    for a in v.get("aliases") or []:
        if isinstance(a, str) and a.upper().startswith("CVE-"):
            return a.upper()
    vid = v.get("id")
    return str(vid) if vid else None


def _fixed_version_from_osv(v: dict[str, Any], package_name: str, ecosystem: str) -> str | None:
    """Pull the recommended fix version from OSV `affected[].ranges[].events[].fixed`.

    Without this, nested OSV findings always carry `fixed_version=None`, which means
    the remediation Crew agent has no upgrade target and cannot open a PR. Returns the
    smallest such "fixed" we see (= the earliest patched release that contains the fix);
    if multiple ranges report different fixes, joins them with commas so the agent has
    options. Returns None if OSV gave us no fixed events for this package.
    """
    affected = v.get("affected")
    if not isinstance(affected, list):
        return None
    pkg_lc = package_name.lower()
    fixed_versions: list[str] = []
    for af in affected:
        if not isinstance(af, dict):
            continue
        pkg = af.get("package") or {}
        if not isinstance(pkg, dict):
            continue
        if (str(pkg.get("name") or "").lower() != pkg_lc):
            continue
        if ecosystem and str(pkg.get("ecosystem") or "") != ecosystem:
            continue
        for rng in af.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                fx = ev.get("fixed")
                if isinstance(fx, str) and fx.strip():
                    fixed_versions.append(fx.strip())
    if not fixed_versions:
        return None
    # Deduplicate while preserving order; cap to keep finding rows readable.
    seen: set[str] = set()
    deduped: list[str] = []
    for fv in fixed_versions:
        if fv not in seen:
            seen.add(fv)
            deduped.append(fv)
    return ", ".join(deduped[:5])


def _severity_from_osv(v: dict[str, Any]) -> str:
    sev = v.get("severity")
    if isinstance(sev, list) and sev:
        s0 = sev[0]
        if isinstance(s0, dict):
            score = str(s0.get("score") or "").upper()
            if "CRITICAL" in score or s0.get("type") == "CVSS_V3":
                try:
                    sc = float(str(s0.get("score", "")).split("/")[0])
                    if sc >= 9:
                        return "critical"
                    if sc >= 7:
                        return "high"
                    if sc >= 4:
                        return "medium"
                    if sc > 0:
                        return "low"
                except (TypeError, ValueError):
                    pass
    return "medium"


def _load_cdx_graph(
    cdx_path: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]], list[str]]:
    """Return (ref -> component dict, ref -> child refs, root refs)."""
    raw = json.loads(cdx_path.read_text(encoding="utf-8", errors="replace"))
    comps_raw = raw.get("components")
    if not isinstance(comps_raw, list):
        return {}, [], []

    ref_to_comp: dict[str, dict[str, Any]] = {}
    for c in comps_raw:
        if not isinstance(c, dict):
            continue
        br = c.get("bom-ref") or c.get("bom_ref")
        purl = c.get("purl")
        key = str(br).strip() if br else (str(purl).strip() if purl else "")
        if not key:
            continue
        ref_to_comp[key] = c
        if purl and str(purl).strip() not in ref_to_comp:
            ref_to_comp[str(purl).strip()] = c

    children: dict[str, list[str]] = {}
    deps_raw = raw.get("dependencies")
    if isinstance(deps_raw, list):
        for block in deps_raw:
            if not isinstance(block, dict):
                continue
            ref = block.get("ref")
            if not ref:
                continue
            ref_s = str(ref).strip()
            d_on = block.get("dependsOn")
            ch: list[str] = []
            if isinstance(d_on, list):
                ch = [str(x).strip() for x in d_on if x]
            children[ref_s] = ch

    # Roots: metadata.component or refs that never appear as a child.
    all_child_refs: set[str] = set()
    for ch in children.values():
        all_child_refs.update(ch)

    roots: list[str] = []
    meta = raw.get("metadata")
    if isinstance(meta, dict):
        mc = meta.get("component")
        if isinstance(mc, dict):
            mbr = mc.get("bom-ref") or mc.get("bom_ref") or mc.get("purl")
            if mbr:
                roots.append(str(mbr).strip())

    # Fallback (no metadata.component) OR the metadata.component ref is a `type:
    # file` repo-directory placeholder that Syft doesn't link into the dep
    # graph — treat packages with no parents as direct children of the root.
    # Without this, repos where metadata.component is a disconnected placeholder
    # produce zero nested-OSV rows even when the dep graph has thousands of nodes.
    orphan_refs = [
        r for r in (set(children.keys()) | set(ref_to_comp.keys())) if r not in all_child_refs
    ]
    # Remove the roots themselves from orphan_refs so we don't self-link.
    orphan_refs = [r for r in orphan_refs if r and r not in roots]

    if not roots:
        roots = orphan_refs[:5] if orphan_refs else list(ref_to_comp.keys())[:1]
    else:
        # Detect disconnected root: root has no children in the dependency graph
        # AND orphans exist → synthesize an edge so the BFS walks into the real packages.
        meta_root = roots[0]
        if not children.get(meta_root) and orphan_refs:
            children[meta_root] = orphan_refs[:5000]

    roots = [r for r in roots if r]
    return ref_to_comp, children, roots


def build_transitive_osv_rows(
    *,
    cdx_path: Path,
    scan_id: ObjectId,
    ref_to_component_oid: dict[str, ObjectId],
    transitive_min_depth: int,
    transitive_max_depth: int,
    max_nodes: int,
    deadline_sec: int | None = None,
) -> list[dict[str, Any]]:
    """
    Walk SBOM dependency graph; for nodes in [min_depth, max_depth], query OSV.
    Rows match the shape expected by finding_sync (Trivy-like) plus analysis_scope/path fields.

    `deadline_sec` (NFR P-04) caps total wall-clock time for the walk. When exceeded,
    we break out with whatever we've collected so far. This is distinct from
    `max_nodes` — a graph can have few nodes but a single OSV-query fan-out that
    takes minutes. Set to None to disable.
    """
    ref_to_comp, children_map, roots = _load_cdx_graph(cdx_path)
    if not roots or not ref_to_comp:
        return []

    rows: list[dict[str, Any]] = []
    visited: set[str] = set()
    osv_done: set[tuple[str, str, str]] = set()
    deadline_ts = (time.monotonic() + float(deadline_sec)) if deadline_sec and deadline_sec > 0 else None

    q: deque[tuple[str, int, list[str]]] = deque()
    for r in roots:
        q.append((r, 0, []))

    while q and len(visited) < max_nodes:
        if deadline_ts is not None and time.monotonic() >= deadline_ts:
            # Budget burned — return partial results so the scan still progresses.
            break
        ref, depth, chain_names = q.popleft()
        if ref in visited:
            continue
        visited.add(ref)

        comp = ref_to_comp.get(ref)
        if not comp:
            # Try resolving by purl-only key
            comp = ref_to_comp.get(ref.split("?")[0])

        version = (comp or {}).get("version")
        purl = (comp or {}).get("purl")
        # Canonical scoped form for npm so OSV doesn't match malware
        # advisories on the bare basename of an unrelated package
        # (e.g. `@jridgewell/gen-mapping` vs unscoped `gen-mapping`).
        pkg_name = full_package_name(comp or {}) if comp else ""
        ver_s = str(version).strip() if version is not None else ""
        eco = _purl_ecosystem(str(purl) if purl else None)

        path_sig = " > ".join(chain_names + ([pkg_name] if pkg_name else []))[:400]

        if (
            eco
            and pkg_name
            and ver_s
            and transitive_min_depth <= depth <= transitive_max_depth
        ):
            ok = (eco, pkg_name.lower(), ver_s)
            if ok not in osv_done:
                osv_done.add(ok)
                raw_osv = osv_query_package_version(pkg_name, ver_s, eco)
                vulns = (raw_osv or {}).get("vulns") if isinstance(raw_osv, dict) else None
                if isinstance(vulns, list):
                    for vul in vulns[:50]:
                        if not isinstance(vul, dict):
                            continue
                        vid = vul.get("id")
                        if not vid:
                            continue
                        cve_id = _cve_from_osv_vuln(vul) or str(vid)
                        sev = _severity_from_osv(vul)
                        fixed_v = _fixed_version_from_osv(vul, pkg_name, eco)
                        cid = ref_to_component_oid.get(ref)
                        if cid is None and purl:
                            cid = ref_to_component_oid.get(str(purl).strip())

                        rows.append(
                            {
                                "scan_id": scan_id,
                                "component_id": cid,
                                "cve_id": cve_id,
                                "package_name": pkg_name,
                                "severity": sev,
                                "cvss_score": None,
                                "description": (vul.get("summary") or vul.get("details") or "")[:8000]
                                or None,
                                "affected_versions": ver_s,
                                "fixed_version": fixed_v,
                                "status": "open",
                                "reachability": "unknown",
                                "analysis_scope": "nested_osv",
                                "dependency_depth": depth,
                                "dependency_chain": list(chain_names + ([pkg_name] if pkg_name else [])),
                                "finding_source": "nested_osv",
                                "path_signature": path_sig,
                            }
                        )

        if depth >= transitive_max_depth:
            continue

        for ch in children_map.get(ref, []) or []:
            if not ch:
                continue
            ch_comp = ref_to_comp.get(ch)
            nm = full_package_name(ch_comp or {}) or ch
            q.append((ch, depth + 1, chain_names + ([nm] if nm else [])))

    return rows
