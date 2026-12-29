#!/usr/bin/env python3
"""Render Homebrew/winget manifests with published release SHA-256 values."""
import pathlib, re, sys, urllib.request

version = sys.argv[1] if len(sys.argv) > 1 else "v0.0.1"
out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "dist")
repo = "https://github.com/LingoQL/lingopack"
out.mkdir(parents=True, exist_ok=True)
sums = urllib.request.urlopen(f"{repo}/releases/download/{version}/SHA256SUMS.txt", timeout=30).read().decode()
checksums = {}
for line in sums.splitlines():
    parts = line.split()
    if len(parts) == 2:
        checksums[parts[1]] = parts[0]

def sha(target):
    for name, digest in checksums.items():
        if target in name:
            return digest
    return "__MISSING_SHA256__"

def render(src, replacements, dest):
    text = pathlib.Path(src).read_text()
    for old, new in replacements.items():
        text = text.replace(old, new)
    (out / dest).parent.mkdir(parents=True, exist_ok=True)
    (out / dest).write_text(text)

# Homebrew formula: one release tarball per platform pair.
hb = pathlib.Path("packaging/homebrew/lingopack.rb.tmpl").read_text()
hb = hb.replace("__MACOS_ARM64_SHA256__", sha("aarch64-apple-darwin"))
hb = hb.replace("__LINUX_X86_64_SHA256__", sha("x86_64-unknown-linux-gnu"))
hb = hb.replace("__LINUX_ARM64_SHA256__", sha("aarch64-unknown-linux-gnu"))
(out / "homebrew").mkdir(parents=True, exist_ok=True)
(out / "homebrew" / "lingopack.rb").write_text(hb)
for name in ["LingoQL.LingoPack.yaml", "LingoQL.LingoPack.installer.yaml", "LingoQL.LingoPack.locale.en-US.yaml"]:
    text = pathlib.Path("packaging/winget", name).read_text()
    text = text.replace("__WINDOWS_X64_SHA256__", sha("x86_64-pc-windows-msvc"))
    text = text.replace("__WINDOWS_ARM64_SHA256__", sha("aarch64-pc-windows-msvc"))
    (out / "winget" / name).parent.mkdir(parents=True, exist_ok=True)
    (out / "winget" / name).write_text(text)
print(f"Rendered Homebrew and winget manifests for {version} into {out}")
