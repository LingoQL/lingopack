#!/usr/bin/env python3
"""Refresh Rust, Cargo.lock, base-image tags, and report latest external resources.

Subcommands:
  check          Query latest stable Rust/base images and print planned updates
  apply          Apply updates to Rust pins, Cargo.lock, image config/constants,
                 docs, CHANGELOG, and reports/upgrade-report.md
  render         Regenerate crates/lingopack-core/src/images.rs from config only
  image CONST    Print one configured image value (used by tests/CI)
  selftest       Offline unit checks for tag selection and config validity

The GitHub workflow .github/workflows/upgrade.yml runs `apply`, executes the
Rust and language test suites, and only then publishes a new release.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "tools" / "upgrade-config.json"
IMAGES_RS = ROOT / "crates" / "lingopack-core" / "src" / "images.rs"
REPORT_PATH = ROOT / "reports" / "upgrade-report.md"
USER_AGENT = "LingoPack-Upgrade/1.0 (https://github.com/LingoQL/lingopack)"


def load_config():
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def save_config(config):
    CONFIG_PATH.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


def fetch_text(url, timeout=25):
    last_error = None
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            if error.code == 404:
                raise
            last_error = error
            if error.code == 429:
                time.sleep(2 * (attempt + 1))
                continue
            if 500 <= error.code < 600:
                time.sleep(1 + attempt)
                continue
            raise
        except Exception as error:  # network timeout / transient disconnect
            last_error = error
            time.sleep(1 + attempt)
    raise RuntimeError(f"request failed for {url}: {last_error}")


def render_tag(current_tag, pattern, values):
    match = re.fullmatch(pattern, current_tag)
    if not match:
        raise ValueError(f"current tag {current_tag!r} does not match {pattern!r}")
    spans = [match.span(index) for index in range(1, (match.lastindex or 0) + 1)]
    if len(spans) != len(values):
        raise ValueError(f"tag pattern {pattern!r} expects {len(spans)} groups, got {len(values)}")
    rendered = current_tag
    for (start, end), value in sorted(zip(spans, values), key=lambda item: item[0][0], reverse=True):
        rendered = rendered[:start] + str(value) + rendered[end:]
    return rendered


def candidate_tags(current_tag, pattern, max_major=None):
    match = re.fullmatch(pattern, current_tag)
    if not match:
        raise ValueError(f"current tag {current_tag!r} does not match {pattern!r}")
    current = tuple(int(group) for group in match.groups())
    candidates = []
    if len(current) == 1:
        major = current[0]
        limit = max_major if max_major is not None else major + 10
        if limit < major:
            raise ValueError("max_major cannot be below current major")
        for value in range(major + 1, limit + 1):
            candidates.append((value,))
        if max_major is not None:
            for value in range(max_major + 1, max_major + 4):
                candidates.append((value,))
    elif len(current) == 2:
        major, minor = current
        for next_minor in range(minor + 1, minor + 7):
            candidates.append((major, next_minor))
        for next_major in range(major + 1, major + 4):
            if max_major is not None and next_major > max_major:
                continue
            for next_minor in (0, 1):
                candidates.append((next_major, next_minor))
        if max_major is not None:
            for next_major in range(max_major + 1, max_major + 3):
                candidates.append((next_major, 0))
    else:
        raise ValueError(f"unsupported tag pattern with {len(current)} version groups: {pattern}")
    return sorted(set(candidates), key=lambda values: (values[0] > (max_major if max_major is not None else 10**9), values))


class RegistryClient:
    def __init__(self):
        self._mcr_tags = {}

    def tag_exists(self, registry, repository, tag):
        if registry == "dockerhub":
            url = f"https://registry.hub.docker.com/v2/repositories/{repository}/tags/{tag}"
            try:
                fetch_text(url, timeout=15)
                return True
            except urllib.error.HTTPError as error:
                if error.code == 404:
                    return False
                raise
        if registry == "mcr":
            if repository not in self._mcr_tags:
                data = json.loads(fetch_text(f"https://mcr.microsoft.com/v2/{repository}/tags/list"))
                self._mcr_tags[repository] = set(data.get("tags") or [])
            return tag in self._mcr_tags[repository]
        raise ValueError(f"unsupported registry {registry!r}")

    def latest_tag(self, registry, repository, current_tag, pattern, max_major=None):
        match = re.fullmatch(pattern, current_tag)
        if not match:
            raise ValueError(f"current tag {current_tag!r} does not match {pattern!r}")
        current = tuple(int(group) for group in match.groups())
        families = []
        if len(current) == 1:
            major = current[0]
            upper = max_major if max_major is not None else major + 10
            if upper < major:
                raise ValueError("max_major cannot be below current major")
            families.append([(value,) for value in range(major + 1, upper + 1)])
            if max_major is not None:
                families.append([(value,) for value in range(max_major + 1, max_major + 4)])
        elif len(current) == 2:
            major, minor = current
            families.append([(major, next_minor) for next_minor in range(minor + 1, minor + 5)])
            for next_major in range(major + 1, major + 4):
                if max_major is not None and next_major > max_major:
                    continue
                families.append([(next_major, 0), (next_major, 1)])
            if max_major is not None:
                families.append([(next_major, 0) for next_major in range(max_major + 1, max_major + 3)])
        else:
            raise ValueError(f"unsupported tag pattern with {len(current)} version groups: {pattern}")
        existing = []
        for family in families:
            for values in family:
                tag = render_tag(current_tag, pattern, values)
                if not self.tag_exists(registry, repository, tag):
                    break
                existing.append((values, tag))
        if not existing:
            return None, []
        allowed = [item for item in existing if max_major is None or item[0][0] <= max_major]
        blocked = [item for item in existing if max_major is not None and item[0][0] > max_major]
        if not allowed:
            return None, [tag for _, tag in blocked]
        chosen = max(allowed, key=lambda item: item[0])
        return chosen[1], [tag for _, tag in blocked]


def split_image(image):
    prefix, sep, tag = image.rpartition(":")
    if not sep or "/" in tag:
        raise ValueError(f"image reference has no tag: {image}")
    return prefix, tag


def plan_image_updates(client, config):
    updates = []
    for entry in config["images"]:
        pattern = entry.get("candidate_regex")
        if not pattern:
            continue
        prefix, current_tag = split_image(entry["value"])
        max_major = entry.get("max_major")
        latest, blocked = client.latest_tag(
            entry["registry"], entry["repository"], current_tag, pattern, max_major=max_major
        )
        update = {
            "const": entry["const"],
            "old": entry["value"],
            "new": entry["value"],
            "blocked": blocked,
            "note": entry.get("note", ""),
        }
        if latest and latest != current_tag:
            new_tag = render_tag(current_tag, pattern, tuple(int(group) for group in re.fullmatch(pattern, latest).groups()))
            update["new"] = f"{prefix}:{new_tag}"
            updates.append(update)
        elif blocked:
            updates.append(update)
    return updates


def fetch_rust_stable():
    manifest = fetch_text("https://static.rust-lang.org/dist/channel-rust-stable.toml")
    match = re.search(r'\[pkg\.rustc\]\s*\nversion = "([0-9]+\.[0-9]+\.[0-9]+)', manifest)
    if not match:
        raise RuntimeError("cannot parse latest Rust stable version from channel manifest")
    return match.group(1)


def fetch_latest_resources():
    resources = {}
    try:
        node_index = json.loads(fetch_text("https://nodejs.org/dist/index.json"))
        lts = next((entry for entry in node_index if entry.get("lts")), None)
        if lts:
            resources["node_latest_lts"] = lts["version"]
        stable = next((entry for entry in node_index if entry.get("lts") and entry["version"].endswith(".0")), lts)
        if stable:
            resources["node_latest_stable"] = stable["version"]
        resources["node_latest_index"] = node_index[0]["version"] if node_index else None
    except Exception as error:
        resources["node_latest_error"] = str(error)
    try:
        go_index = json.loads(fetch_text("https://go.dev/dl/?mode=json"))
        if go_index:
            resources["go_latest_stable"] = go_index[0].get("version")
    except Exception as error:
        resources["go_latest_error"] = str(error)
    return resources


def parse_cargo_lock():
    path = ROOT / "Cargo.lock"
    if not path.exists():
        return {}
    packages = {}
    name = None
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped == "[[package]]":
            name = None
        elif stripped.startswith("name = "):
            name = stripped.split('"')[1]
        elif stripped.startswith("version = ") and name:
            packages[name] = stripped.split('"')[1]
            name = None
    return packages


def run_cargo_update():
    before = parse_cargo_lock()
    proc = subprocess.run(["cargo", "update"], cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo update failed:\n{proc.stdout}")
    after = parse_cargo_lock()
    changes = []
    for name in sorted(set(before) | set(after)):
        if before.get(name) != after.get(name):
            changes.append({"name": name, "old": before.get(name), "new": after.get(name)})
    return changes


def read_rust_versions():
    toolchain = (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
    match = re.search(r'channel = "([^"]+)"', toolchain)
    full = match.group(1) if match else ""
    return full, ".".join(full.split(".")[:2])


def update_rust_files(old_full, new_full):
    old_short, new_short = ".".join(old_full.split(".")[:2]), ".".join(new_full.split(".")[:2])
    changed_files = []
    if old_full != new_full:
        toolchain_path = ROOT / "rust-toolchain.toml"
        text = toolchain_path.read_text(encoding="utf-8")
        toolchain_path.write_text(re.sub(r'channel = "[^"]+"', f'channel = "{new_full}"', text, count=1), encoding="utf-8")
        changed_files.append(str(toolchain_path.relative_to(ROOT)))
        cargo_path = ROOT / "Cargo.toml"
        text = cargo_path.read_text(encoding="utf-8")
        updated = re.sub(r'rust-version = "[^"]+"', f'rust-version = "{new_short}"', text, count=1)
        if updated != text:
            cargo_path.write_text(updated, encoding="utf-8")
            changed_files.append(str(cargo_path.relative_to(ROOT)))
        for workflow in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            text = workflow.read_text(encoding="utf-8")
            if old_full in text:
                workflow.write_text(text.replace(old_full, new_full), encoding="utf-8")
                changed_files.append(str(workflow.relative_to(ROOT)))
        for doc in [ROOT / "README.md", ROOT / "FEATURE_MATRIX.md", ROOT / "reports" / "test-summary.md"]:
            if doc.exists():
                text = doc.read_text(encoding="utf-8")
                updated = text.replace(old_full, new_full).replace(f"Rust {old_short}", f"Rust {new_short}")
                if updated != text:
                    doc.write_text(updated, encoding="utf-8")
                    changed_files.append(str(doc.relative_to(ROOT)))
    return changed_files


def generate_images_rs(config):
    lines = [
        "// @generated by scripts/upgrade.py from tools/upgrade-config.json",
        "// Do not edit this file by hand; run `python3 scripts/upgrade.py apply`.",
        "// The upgrade workflow regenerates it after verifying new image tags.",
        "",
    ]
    for entry in config["images"]:
        lines.append(f'pub const {entry["const"]}: &str = "{entry["value"]}";')
    lines.append("")
    rendered = "\n".join(lines)
    if not IMAGES_RS.exists() or IMAGES_RS.read_text(encoding="utf-8") != rendered:
        IMAGES_RS.write_text(rendered, encoding="utf-8")
        return True
    return False


def update_docs_images(updates):
    docs = [ROOT / "README.md", ROOT / "FEATURE_MATRIX.md", ROOT / "docs" / "architecture" / "security-backends.md"]
    replacements = sorted(((item["old"], item["new"]) for item in updates if item["old"] != item["new"]), key=lambda pair: len(pair[0]), reverse=True)
    changed = []
    for doc in docs:
        if not doc.exists():
            continue
        text = doc.read_text(encoding="utf-8")
        updated = text
        for old, new in replacements:
            updated = updated.replace(old, new)
        if updated != text:
            doc.write_text(updated, encoding="utf-8")
            changed.append(str(doc.relative_to(ROOT)))
    return changed


def build_report(plan, resources, applied):
    lines = ["# Automated upgrade report", "", f"Generated: {datetime.now(timezone.utc).isoformat()}", ""]
    lines.append("## Rust toolchain")
    if plan["rust_old"] == plan["rust_new"]:
        lines.append(f"- Unchanged: {plan['rust_new']} (latest stable channel)")
    else:
        lines.append(f"- `{plan['rust_old']}` → `{plan['rust_new']}`")
    lines.append("")
    lines.append("## Cargo dependencies")
    if plan["cargo_changes"]:
        for change in plan["cargo_changes"]:
            old = change["old"] or "(new)"
            new = change["new"] or "(removed)"
            lines.append(f"- {change['name']}: `{old}` → `{new}`")
    else:
        lines.append("- Cargo.lock unchanged (no newer semver-compatible versions).")
    lines.append("")
    lines.append("## Base images")
    image_changes = [item for item in plan["images"] if item["old"] != item["new"]]
    blocked = [item for item in plan["images"] if item["blocked"]]
    if image_changes:
        for item in image_changes:
            lines.append(f"- {item['const']}: `{item['old']}` → `{item['new']}`")
    else:
        lines.append("- No default image tags changed.")
    for item in blocked:
        note = f" ({item['note']})" if item.get("note") else ""
        lines.append(f"- {item['const']}: newer candidate(s) {', '.join(item['blocked'])} held back{note}")
    lines.append("")
    lines.append("## Latest upstream resources")
    if resources.get("node_latest_lts"):
        lines.append(f"- Node.js latest LTS: {resources['node_latest_lts']} (latest release {resources.get('node_latest_index')}); verified downloads resolve dynamically from nodejs.org.")
    if resources.get("go_latest_stable"):
        lines.append(f"- Go latest stable: {resources['go_latest_stable']}; verified downloads resolve dynamically from go.dev.")
    for key, label in (("node_latest_error", "Node.js"), ("go_latest_error", "Go")):
        if resources.get(key):
            lines.append(f"- {label} metadata lookup warning: {resources[key]}")
    lines.append("")
    lines.append("## Applied" if applied else "## Dry run")
    lines.append("- Run `python3 scripts/upgrade.py apply` and the upgrade workflow to validate and publish." if not applied else "- Updates applied; the GitHub upgrade workflow runs Rust, Docker, and language tests before publishing a new version.")
    lines.append("")
    return "\n".join(lines)


def do_update(args, apply):
    config = load_config()
    rust_old, _ = read_rust_versions()
    rust_new = fetch_rust_stable()
    resources = fetch_latest_resources()
    client = RegistryClient()
    image_updates = plan_image_updates(client, config)
    cargo_changes = []
    if apply and not args.skip_cargo:
        cargo_changes = run_cargo_update()
    plan = {
        "rust_old": rust_old,
        "rust_new": rust_new,
        "cargo_changes": cargo_changes,
        "images": image_updates,
        "resources": resources,
    }
    report = build_report(plan, resources, apply)
    if args.json:
        print(json.dumps(plan, indent=2))
    else:
        print(report)
    if not apply:
        return 0
    changed = []
    changed.extend(update_rust_files(rust_old, rust_new))
    image_changed_config = False
    for update in image_updates:
        if update["old"] != update["new"]:
            for entry in config["images"]:
                if entry["const"] == update["const"]:
                    entry["value"] = update["new"]
                    image_changed_config = True
    if image_changed_config:
        save_config(config)
        changed.append(str(CONFIG_PATH.relative_to(ROOT)))
        changed.extend(update_docs_images(image_updates))
    if generate_images_rs(config):
        changed.append(str(IMAGES_RS.relative_to(ROOT)))
    for change in cargo_changes:
        if "Cargo.lock" not in changed and (ROOT / "Cargo.lock").exists():
            changed.append("Cargo.lock")
            break
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(report, encoding="utf-8")
    changed.append(str(REPORT_PATH.relative_to(ROOT)))
    actual_changes = rust_old != rust_new or image_changed_config or bool(cargo_changes)
    if actual_changes:
        changelog = ROOT / "CHANGELOG.md"
        text = changelog.read_text(encoding="utf-8")
        marker = "## [Unreleased]"
        section_lines = [f"## Automated upgrade — {datetime.now(timezone.utc).date().isoformat()}", ""]
        if rust_old != rust_new:
            section_lines.append(f"- Rust toolchain `{rust_old}` → `{rust_new}` (including pinned workflows).")
        if image_changes := [item for item in image_updates if item["old"] != item["new"]]:
            section_lines.append("- Default base images updated: " + ", ".join(f"{item['old']} → {item['new']}" for item in image_changes) + ".")
        if cargo_changes:
            section_lines.append(f"- Cargo.lock updated: {len(cargo_changes)} package version change(s).")
        section_lines.append(f"- Latest upstream resources checked: Node.js {resources.get('node_latest_lts', 'unknown')}, Go {resources.get('go_latest_stable', 'unknown')}.")
        section_lines.append("")
        section = "\n".join(section_lines) + "\n"
        if marker in text:
            text = text.replace(marker, section + marker, 1)
        else:
            text = section + "\n" + text
        changelog.write_text(text, encoding="utf-8")
        changed.append(str(changelog.relative_to(ROOT)))
    print("\nchanged files:")
    for path in sorted(set(changed)):
        print(f"- {path}")
    return 0 if actual_changes else 2


def selftest():
    assert render_tag("3.14-bookworm", r"^(\d+)\.(\d+)-bookworm$", (3, 15)) == "3.15-bookworm"
    assert render_tag("10.0", r"^(\d+)\.0$", (11,)) == "11.0"
    assert render_tag("26.04", r"^(\d+)\.04$", (28,)) == "28.04"
    candidates = candidate_tags("3.14-bookworm", r"^(\d+)\.(\d+)-bookworm$")
    assert (3, 15) in candidates and (4, 0) in candidates
    config = load_config()
    consts = [entry["const"] for entry in config["images"]]
    assert len(consts) == len(set(consts)), "duplicate image const"
    for entry in config["images"]:
        prefix, tag = split_image(entry["value"])
        assert prefix and tag
        if entry.get("candidate_regex"):
            assert re.fullmatch(entry["candidate_regex"], tag), f"{entry['const']} value does not match candidate_regex"
    print("selftest passed")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "apply"):
        item = sub.add_parser(name)
        item.add_argument("--json", action="store_true")
        if name == "apply":
            item.add_argument("--skip-cargo", action="store_true", help="Do not run cargo update (for local tooling tests)")
    sub.add_parser("render")
    image_parser = sub.add_parser("image")
    image_parser.add_argument("const")
    sub.add_parser("selftest")
    args = parser.parse_args()
    if args.command == "selftest":
        return selftest()
    if args.command == "render":
        return 0 if (generate_images_rs(load_config()) or True) else 0
    if args.command == "image":
        for entry in load_config()["images"]:
            if entry["const"] == args.const:
                print(entry["value"])
                return 0
        raise SystemExit(f"unknown image const {args.const}")
    if args.command == "check":
        return do_update(args, apply=False)
    if args.command == "apply":
        return do_update(args, apply=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
