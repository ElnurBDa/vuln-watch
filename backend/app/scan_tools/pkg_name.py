"""Canonical package-name helpers.

CycloneDX components emitted by Trivy commonly split a scoped npm
package across two fields — e.g. ``name="check"``, ``group="@astrojs"``
— with the full identity only fully recoverable from the PURL
(``pkg:npm/%40astrojs/check@0.9.8``). Downstream consumers (typosquat
detector, OSV nested walker) need the **scoped form** ``@astrojs/check``
to do correct matching:

* OSV's npm advisory database keys scoped packages under their full
  scoped name. Querying with the bare basename pulls back malware /
  CVE rows for completely unrelated packages with the same basename.
* Typosquat distance comparisons against bare popular names like
  ``check``/``ws``/``jest`` light up scoped legitimate packages
  systematically.

Pure string handling — no network, no DB. Centralised so both
subsystems agree on the same canonicalisation.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote


def full_npm_name(component: dict[str, Any]) -> str:
    """Return the canonical npm package name from a CycloneDX-shaped
    component dict. ``@scope/name`` for scoped packages, plain ``name``
    otherwise. Returns ``""`` if the component has no usable name.

    Reads in priority order:

    1. PURL — the canonical CycloneDX identity, URL-decoded for `%40`.
    2. ``group`` field (Trivy/Syft sometimes set ``group="@scope"``
       and ``name="basename"``).
    3. ``name`` alone (unscoped fallback).
    """
    name = (component.get("name") or "").strip()
    purl = (component.get("purl") or "").strip()

    if purl.startswith("pkg:npm/"):
        body = unquote(purl[len("pkg:npm/"):])
        # body is one of:
        #   "@scope/name@version"  → scoped
        #   "@scope/name"          → scoped, no version
        #   "name@version"         → unscoped
        #   "name"                 → unscoped, no version
        if body.startswith("@"):
            try:
                scope_part, rest = body.split("/", 1)  # ('@scope', 'name@version')
            except ValueError:
                return name  # malformed PURL — fall back
            base = rest.split("@", 1)[0]  # strip @version
            if base:
                return f"{scope_part}/{base}"
            return name
        # Unscoped — strip @version if present.
        return body.split("@", 1)[0] or name

    group = (component.get("group") or "").strip()
    if group and name:
        scope = group if group.startswith("@") else f"@{group}"
        return f"{scope}/{name}"
    return name


def full_package_name(component: dict[str, Any]) -> str:
    """Ecosystem-aware front door for :func:`full_npm_name`. Routes
    through the npm path whenever the component looks npm-ish:

    * explicit ``pkg:npm/...`` PURL, OR
    * a ``group`` field (the CycloneDX-canonical place to put the
      ``@scope`` for npm), OR
    * no PURL at all (we can't tell — try the npm canonicalisation,
      which falls back to the bare name when nothing scoped-looking
      is present).

    Returns the bare component name for explicitly-typed non-npm PURLs
    (``pkg:pypi/...``, ``pkg:maven/...``, etc.) — those ecosystems
    don't split scope/basename in the CycloneDX shape we handle today.
    """
    purl = (component.get("purl") or "").strip()
    if purl.startswith("pkg:") and not purl.startswith("pkg:npm/"):
        return (component.get("name") or "").strip()
    return full_npm_name(component)
