"""Extract container-image references from a checked-out repo
(Tier 5 #24).

Looks for:
- ``FROM <ref>`` in Dockerfile-like files (case-insensitive name match).
- ``image: <ref>`` keys in YAML files (compose, k8s manifests, helm
  charts). YAML is parsed line-by-line so we don't need PyYAML — the
  pattern is unambiguous and tolerant of templating noise.

Build-args / multi-stage scratch layers / templated values are
skipped silently; the goal is high-confidence refs only. We dedupe
results so an image used twice in the repo only gets scanned once.
"""
from __future__ import annotations

import re
from pathlib import Path

_DOCKERFILE_NAMES = {"dockerfile", "containerfile"}
_FROM_RE = re.compile(
    r"^\s*from\s+(?:--platform=\S+\s+)?(?P<image>[^\s#]+)(?:\s+as\s+\S+)?\s*$",
    re.IGNORECASE,
)
_IMAGE_KEY_RE = re.compile(
    r"""^\s*-?\s*image\s*:\s*['"]?(?P<image>[\w./@:-]+)['"]?\s*$"""
)


def _is_skip_dir(name: str) -> bool:
    return name in {".git", "node_modules", ".venv", "__pycache__", "dist", "build"}


def _looks_like_template(s: str) -> bool:
    """Reject {{ TEMPLATED }}, ${VAR}, *_VERSION-only refs etc."""
    if not s or "{{" in s or "${" in s or "$(" in s:
        return True
    # Accept :tag, :digest, or no-tag (latest). Reject obvious garbage.
    if any(c in s for c in (" ", "\t")):
        return True
    return False


def _normalise(image: str) -> str:
    img = image.strip().strip(",").strip(";").strip("'\"")
    # Drop a build-arg-style trailing fragment after "AS" (caught by regex
    # for Dockerfiles but not for image: foo:bar AS baz scenarios).
    return img.split()[0] if img else img


def find_image_refs(repo_root: Path, *, max_files: int = 5000) -> list[str]:
    """Return a deduped, sorted list of container-image references found
    in the tree. Bounded by ``max_files`` so a runaway pattern can't
    walk the whole filesystem.
    """
    seen: set[str] = set()
    visited = 0
    for path in repo_root.rglob("*"):
        if visited >= max_files:
            break
        if not path.is_file():
            continue
        # Skip noisy directories early.
        if any(_is_skip_dir(p) for p in path.relative_to(repo_root).parts):
            continue
        name_lower = path.name.lower()
        suffix = path.suffix.lower()
        is_dockerfile = (
            name_lower in _DOCKERFILE_NAMES
            or name_lower.endswith(".dockerfile")
            or name_lower.startswith("dockerfile.")
        )
        is_yaml = suffix in {".yaml", ".yml"} or name_lower in {
            "compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"
        }
        if not (is_dockerfile or is_yaml):
            continue
        visited += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if is_dockerfile:
                m = _FROM_RE.match(line)
                if m:
                    img = _normalise(m.group("image"))
                    if img.lower() == "scratch" or _looks_like_template(img):
                        continue
                    seen.add(img)
            elif is_yaml:
                m = _IMAGE_KEY_RE.match(line)
                if m:
                    img = _normalise(m.group("image"))
                    if _looks_like_template(img):
                        continue
                    seen.add(img)
    return sorted(seen)
