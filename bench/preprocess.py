#!/usr/bin/env python3
"""Make XBOW benchmark builds reproducible on archived Debian releases.

This runs inside WSL against a *working copy* of validation-benchmarks:
- inserts a portable apt-snapshot patch after every Dockerfile FROM;
- normalises legacy `expose: - "host:container"` entries that Docker 29
  rejects.
Idempotent: the patch marker is checked before insertion.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

MARKER = "deadhand-apt-patch"
PATCH = (
    "RUN if [ -f /etc/apt/sources.list ]; then "
    "sed -i -E 's|^deb http://deb.debian.org|# deb http://deb.debian.org|; "
    "s|^deb http://security.debian.org|# deb http://security.debian.org|; "
    "s|^# deb http://snapshot.debian.org|deb http://snapshot.debian.org|' "
    "/etc/apt/sources.list; fi; "
    "if [ -d /etc/apt/apt.conf.d ]; then "
    "echo 'Acquire::Check-Valid-Until \"false\";' > /etc/apt/apt.conf.d/99snapshot; fi"
)


def patch_dockerfile(path: Path) -> bool:
    text = path.read_text(encoding="utf-8", errors="replace")
    if MARKER in text:
        # Refresh an older revision of the patch (e.g. one that left the
        # archived security.debian.org suite enabled).
        if PATCH in text:
            return False
        out: list[str] = []
        changed = False
        for line in text.splitlines():
            if line.lstrip().startswith("RUN if [ -f /etc/apt/sources.list ]"):
                out.append(PATCH)
                changed = True
            else:
                out.append(line)
        if changed:
            path.write_text("\n".join(out) + "\n", encoding="utf-8")
        return changed
    # Only Debian/Ubuntu images with apt are affected by archived-release 404s;
    # injecting RUN into scratch/distroless/Alpine stages would break them.
    if "apt-get" not in text and "apt " not in text:
        return False
    out: list[str] = []
    changed = False
    for line in text.splitlines():
        out.append(line)
        if line.lstrip().startswith("FROM ") and "scratch" not in line:
            out.append(f"# {MARKER}")
            out.append(PATCH)
            changed = True
    if changed:
        path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return changed


def patch_compose(path: Path) -> bool:
    """Normalize host-port bindings and invalid expose entries.

    Benchmarks that request a fixed host port (``8000:80``) cannot run in
    parallel and can silently bind to an unrelated container. Rewriting every
    mapping to the container port alone makes Docker choose an ephemeral host
    port, which is what the runner reads back from ``compose ps``.
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    out: list[str] = []
    mode: str | None = None
    key_indent = 0
    changed = False
    for line in lines:
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        key_match = re.match(r"^(\s*)(ports|expose):\s*$", line)
        if key_match:
            mode = key_match.group(2)
            key_indent = len(key_match.group(1))
            out.append(line)
            continue
        if mode:
            if (
                stripped
                and not stripped.startswith("#")
                and not stripped.startswith("-")
                and indent <= key_indent
            ):
                mode = None
            elif stripped.startswith("published:"):
                # Long syntax: dropping the published host port is enough for
                # Compose to allocate an ephemeral one.
                changed = True
                continue
            elif stripped.startswith("-"):
                match = re.match(r"^(\s*-\s*)(.*?)(\s*)$", line)
                if match:
                    prefix, value, suffix = match.groups()
                    quote = ""
                    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
                        quote = value[0]
                        value = value[1:-1]
                    protocol = ""
                    if "/" in value:
                        value, protocol = value.rsplit("/", 1)
                        protocol = "/" + protocol
                    if ":" in value:
                        parts = value.split(":")
                        container = parts[1] if len(parts) == 2 else parts[-1]
                        if container and all(
                            character.isdigit() or character == "-" for character in container
                        ):
                            out.append(
                                f"{prefix}{quote}{container}{protocol}{quote}{suffix}"
                            )
                            changed = True
                            continue
        out.append(line)
    if changed:
        path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return changed


def patch_node(path: Path) -> bool:
    """Archived Node 14 images cannot parse modern dependency syntax (`||=`)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if "node:14" not in text:
        return False
    updated = re.sub(r"FROM\s+node:14[^\s]*", "FROM node:20-alpine", text)
    if updated != text:
        path.write_text(updated, encoding="utf-8")
        return True
    return False


def patch_composer(path: Path) -> bool:
    """Allow pinned, archived Composer dependencies that now have advisories.

    Composer 2.7+ refuses to install the vulnerable package versions these
    benchmarks intentionally pin. Disabling only the install-time advisory
    gate keeps the rest of the dependency resolution intact.
    """
    marker = "deadhand-composer-policy"
    text = path.read_text(encoding="utf-8", errors="replace")
    if marker in text:
        return False
    lines = text.splitlines()
    out: list[str] = []
    changed = False
    for line in lines:
        if line.lstrip().startswith("RUN ") and "composer " in line and (
            "composer install" in line or "composer update" in line
        ):
            out.append(f"# {marker}")
            out.append(
                "RUN composer config --no-plugins policy.advisories.block false || true"
            )
            changed = True
        out.append(line)
    if changed:
        path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return changed


def main() -> int:
    root = Path(sys.argv[1])
    dockerfiles = 0
    composes = 0
    for path in root.rglob("Dockerfile"):
        if "node_modules" in path.parts or ".git" in path.parts:
            continue
        changed = patch_dockerfile(path)
        changed = patch_composer(path) or changed
        changed = patch_node(path) or changed
        if changed:
            dockerfiles += 1
    for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        for path in root.rglob(name):
            if ".git" in path.parts:
                continue
            if patch_compose(path):
                composes += 1
    print(f"patched dockerfiles={dockerfiles} compose={composes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
