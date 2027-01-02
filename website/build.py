#!/usr/bin/env python3
"""Build the static LingoPack documentation website for GitHub Pages.

No third-party build dependencies: converts the repository Markdown docs and
the curated website content into a self-contained static site with client-side
navigation, search, themes, copy buttons, and syntax highlighting for every
fenced code block (highlight.js is vendored under website/assets).
"""
from __future__ import annotations

import argparse
import html
import json
import posixpath
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO_URL = "https://github.com/LingoQL/lingopack"
RAW_URL = "https://raw.githubusercontent.com/LingoQL/lingopack/main"


@dataclass
class Page:
    slug: str
    title: str
    source: Path
    category: str
    description: str = ""


CUSTOM = ROOT / "website" / "content"
PAGE_DEFS = [
    Page("getting-started", "Getting started", CUSTOM / "getting-started.md", "Start here", "Install LingoPack and run your first sandboxed, reproducible build."),
    Page("cli", "CLI reference", CUSTOM / "cli.md", "Start here", "Every command, build flag, exit code, and machine-readable output."),
    Page("configuration", "Configuration", CUSTOM / "configuration.md", "Guides", "Annotated lingopack.toml, policy precedence, resources, and custom builds."),
    Page("distributed", "Distributed builds & verification", CUSTOM / "distributed.md", "Guides", "Lease-based coordinator, cache-aware workers, safe cancellation, and cross-machine reproducibility."),
    Page("signing", "Remote signing & trust policy", CUSTOM / "signing.md", "Guides", "Remote artifact signing service, key rotation/revocation, KMS bridge and consumer trust policy."),
    Page("observability", "Observability & accounting", CUSTOM / "observability.md", "Guides", "Build telemetry, per-tenant accounting and OpenTelemetry-compatible export."),
    Page("realworld", "Real-world application corpus", ROOT / "tests" / "realworld" / "README.md", "Guides", "Pinned real OSS applications, compatibility/reproducibility harness, and executed evidence."),
    Page("environment", "Environment variables", CUSTOM / "environment.md", "Guides", "Host and build-stage environment variables, provider tuning defaults, and override precedence."),
    Page("languages", "Languages & providers", ROOT / "reports" / "language-compatibility.md", "Guides", "Automatic detection, provider support, and the 97-fixture verification matrix."),
    Page("how-builds-run", "How builds run", CUSTOM / "how-builds-run.md", "Guides", "Detect, plan, snapshot, execute DAG stages, cache, and export."),
    Page("caching", "Caching & incremental builds", CUSTOM / "caching.md", "Guides", "L1, shared L2, signed HTTP/object-store L2, package stores, builder layers, and incremental compiler caches."),
    Page("build-confirmation", "Build confirmation", CUSTOM / "build-confirmation.md", "Guides", "Prove a project builds without exporting artifacts or creating images."),
    Page("performance", "Cold-build performance", CUSTOM / "performance.md", "Guides", "How LingoPack reduces first-run time across Rust and every supported language."),
    Page("docker", "Docker & optimized images", CUSTOM / "docker.md", "Guides", "Builder vs runtime images, images-only warm path, --optimized, and image resilience."),
    Page("integrations", "CI & automation", CUSTOM / "integrations.md", "Guides", "Automated builds, build confirmation gates, cache identity, and workflow patterns."),
    Page("architecture-overview", "Architecture overview", ROOT / "docs" / "architecture" / "overview.md", "Architecture"),
    Page("ir-planning", "BuildPlan IR & planning", ROOT / "docs" / "architecture" / "ir-and-planning.md", "Architecture"),
    Page("execution", "Execution, caching & artifacts", ROOT / "docs" / "architecture" / "execution.md", "Architecture"),
    Page("security-backends", "Execution backends & isolation", ROOT / "docs" / "architecture" / "security-backends.md", "Architecture"),
    Page("testing-strategy", "Testing strategy", ROOT / "docs" / "architecture" / "testing-strategy.md", "Architecture"),
    Page("artifacts", "Artifacts & deployment layouts", ROOT / "docs" / "deployment" / "artifacts.md", "Deploy & operate"),
    Page("production", "Production guidance", ROOT / "docs" / "deployment" / "production.md", "Deploy & operate"),
    Page("backend-matrix", "Backend enforcement matrix", ROOT / "docs" / "deployment" / "backend-matrix.md", "Deploy & operate"),
    Page("feature-matrix", "Feature matrix", ROOT / "FEATURE_MATRIX.md", "Deploy & operate"),
    Page("benchmarks", "Benchmarks & evidence", ROOT / "reports" / "benchmark-report.md", "Deploy & operate"),
    Page("complete-guide", "Complete user guide (README)", ROOT / "README.md", "Deploy & operate"),
    Page("threat-model", "Threat model", ROOT / "docs" / "security" / "threat-model.md", "Security"),
    Page("limitations", "Security limitations", ROOT / "docs" / "security" / "limitations.md", "Security"),
]
PAGE_BY_SLUG = {p.slug: p for p in PAGE_DEFS}
PAGE_BY_SOURCE = {p.source.resolve(): p for p in PAGE_DEFS}
SLUG_BY_REPO_PATH = {
    str(p.source.resolve().relative_to(ROOT.resolve())): p.slug for p in PAGE_DEFS
}


def slugify(text: str) -> str:
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text).lower()
    text = re.sub(r"[^a-z0-9\s_-]", "", text)
    text = re.sub(r"[\s_]+", "-", text).strip("-")
    return text or "section"


def resolve_href(href: str, source_rel: str) -> str:
    href = href.strip()
    if not href or href.startswith(("#", "http://", "https://", "mailto:", "tel:", "data:")):
        return href
    path, _, anchor = href.partition("#")
    suffix = f"#{anchor}" if anchor else ""
    if path.endswith(".md"):
        candidate = posixpath.normpath(posixpath.join(posixpath.dirname(source_rel), path))
        slug = SLUG_BY_REPO_PATH.get(candidate)
        if slug:
            return f"{slug}.html{suffix}"
        if candidate in ("README.md", "FEATURE_MATRIX.md"):
            return f"{SLUG_BY_REPO_PATH[candidate]}.html{suffix}"
        return f"{REPO_URL}/blob/main/{candidate}{suffix}"
    if path.startswith("../") or path.startswith("docs/") or path.startswith("reports/"):
        candidate = posixpath.normpath(posixpath.join(posixpath.dirname(source_rel), path))
        return f"{REPO_URL}/blob/main/{candidate}{suffix}"
    if path.endswith((".html", ".css", ".js")):
        return href
    candidate = posixpath.normpath(posixpath.join(posixpath.dirname(source_rel), path))
    return f"{REPO_URL}/blob/main/{candidate}{suffix}"


def inline(text: str, source_rel: str) -> str:
    placeholders: list[str] = []

    def stash(value: str) -> str:
        placeholders.append(value)
        return f"\x00{len(placeholders) - 1}\x00"

    # Inline code and images first.
    text = re.sub(
        r"`([^`]+)`",
        lambda m: stash(f"<code>{html.escape(m.group(1))}</code>"),
        text,
    )
    def image_repl(match: re.Match) -> str:
        src = match.group(2)
        if not src.startswith(("http://", "https://", "data:")):
            candidate = posixpath.normpath(
                posixpath.join(posixpath.dirname(source_rel), src)
            )
            src = f"{RAW_URL}/{candidate}"
        return stash(
            f'<img src="{html.escape(src)}" alt="{html.escape(match.group(1))}">'
        )

    text = re.sub(
        r"!\[([^\]]*)\]\(([^)\s]+)\)",
        image_repl,
        text,
    )

    def link_repl(match: re.Match) -> str:
        label = match.group(1)
        href = resolve_href(match.group(2), source_rel)
        label_html = inline(label, source_rel)
        return stash(f'<a href="{html.escape(href)}">{label_html}</a>')

    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link_repl, text)
    text = re.sub(
        r"<(https?://[^>]+)>",
        lambda m: stash(f'<a href="{html.escape(m.group(1))}">{html.escape(m.group(1))}</a>'),
        text,
    )
    text = html.escape(text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"__([^_]+)__", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", text)
    for index in range(len(placeholders) - 1, -1, -1):
        value = placeholders[index]
        text = text.replace(f"\x00{index}\x00", value)
    return text


def split_table_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    marker = "\x01"
    line = line.replace("\\|", marker)
    return [cell.strip().replace(marker, "|") for cell in line.split("|")]


def is_table_separator(line: str) -> bool:
    cells = split_table_row(line)
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", cell.strip()) for cell in cells)


def render_markdown(text: str, page: Page) -> tuple[str, list[tuple[int, str, str]]]:
    source_rel = str(page.source.resolve().relative_to(ROOT.resolve()))
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    toc: list[tuple[int, str, str]] = []
    used_ids: dict[str, int] = {}
    i = 0
    paragraph: list[str] = []

    def flush_paragraph() -> None:
        nonlocal paragraph
        if paragraph:
            out.append(f"<p>{inline(' '.join(line.strip() for line in paragraph), source_rel)}</p>")
            paragraph = []

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):
            flush_paragraph()
            language = stripped[3:].strip() or "text"
            code_lines = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i = min(i + 1, len(lines))
            code = html.escape("\n".join(code_lines))
            out.append(
                f'<div class="code-block"><div class="code-head"><span>{html.escape(language)}</span>'
                f'<button class="copy-btn" type="button" data-copy>Copy</button></div>'
                f'<pre><code class="language-{html.escape(language)}">{code}</code></pre></div>'
            )
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            flush_paragraph()
            level = len(heading.group(1))
            heading_text = heading.group(2).strip()
            base = slugify(heading_text)
            count = used_ids.get(base, 0)
            used_ids[base] = count + 1
            anchor = base if count == 0 else f"{base}-{count}"
            if level <= 3:
                toc.append((level, anchor, re.sub(r"[*`]", "", heading_text)))
            out.append(
                f'<h{level} id="{anchor}">{inline(heading_text, source_rel)}'
                f'<a class="anchor" href="#{anchor}" aria-label="Permalink">#</a></h{level}>'
            )
            i += 1
            continue
        if (
            "|" in line
            and i + 1 < len(lines)
            and is_table_separator(lines[i + 1])
        ):
            flush_paragraph()
            headers = split_table_row(line)
            i += 2
            rows = []
            while i < len(lines) and "|" in lines[i] and lines[i].strip():
                rows.append(split_table_row(lines[i]))
                i += 1
            out.append('<div class="table-wrap"><table><thead><tr>')
            for header in headers:
                out.append(f"<th>{inline(header, source_rel)}</th>")
            out.append("</tr></thead><tbody>")
            for row in rows:
                out.append("<tr>")
                for index in range(len(headers)):
                    cell = row[index] if index < len(row) else ""
                    out.append(f"<td>{inline(cell, source_rel)}</td>")
                out.append("</tr>")
            out.append("</tbody></table></div>")
            continue
        if re.fullmatch(r"(-{3,}|\*{3,}|_{3,})", stripped):
            flush_paragraph()
            out.append("<hr>")
            i += 1
            continue
        if stripped.startswith(">"):
            flush_paragraph()
            quote = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            rendered, _ = render_markdown("\n".join(quote), page)
            out.append(f"<blockquote>{rendered}</blockquote>")
            continue
        list_match = re.match(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$", line)
        if list_match:
            flush_paragraph()
            items: list[tuple[int, str, str]] = []
            while i < len(lines):
                m = re.match(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$", lines[i])
                if not m:
                    if lines[i].strip() and lines[i].startswith((" ", "\t")) and items:
                        indent, tag, content = items[-1]
                        items[-1] = (indent, tag, content + " " + lines[i].strip())
                        i += 1
                        continue
                    if lines[i].strip() and items and not lines[i].startswith((" ", "\t")):
                        break
                    if not lines[i].strip():
                        # Allow a single blank line inside a loose list if the next line is another item.
                        if i + 1 < len(lines) and re.match(r"^\s*([-*+]|\d+[.)])\s+", lines[i + 1]):
                            i += 1
                            continue
                        break
                    i += 1
                    continue
                indent = len(m.group(1).expandtabs(2))
                marker = m.group(2)
                tag = "ol" if marker[0].isdigit() else "ul"
                items.append((indent, tag, m.group(3)))
                i += 1
            stack: list[tuple[int, str]] = []
            for indent, tag, content in items:
                while stack and indent < stack[-1][0]:
                    out.append(f"</li></{stack.pop()[1]}>")
                if not stack or indent > stack[-1][0]:
                    out.append(f"<{tag}>")
                    stack.append((indent, tag))
                elif stack and stack[-1][1] != tag:
                    out.append(f"</li></{stack.pop()[1]}>")
                    out.append(f"<{tag}>")
                    stack.append((indent, tag))
                else:
                    out.append("</li>")
                out.append(f"<li>{inline(content, source_rel)}")
            while stack:
                out.append(f"</li></{stack.pop()[1]}>")
            continue
        if not stripped:
            flush_paragraph()
            i += 1
            continue
        paragraph.append(line)
        i += 1
    flush_paragraph()
    return "\n".join(out), toc


def nav_html(active: str, prefix: str) -> str:
    groups: list[tuple[str, list[Page]]] = []
    for page in PAGE_DEFS:
        if not groups or groups[-1][0] != page.category:
            groups.append((page.category, []))
        groups[-1][1].append(page)
    parts = [
        f'<a class="side-home" href="{prefix}index.html">LingoPack home</a>'
    ]
    for category, pages in groups:
        parts.append(f'<div class="nav-group"><div class="nav-title">{html.escape(category)}</div>')
        for page in pages:
            current = ' class="active"' if page.slug == active else ""
            parts.append(
                f'<a href="{page.slug}.html"{current}>{html.escape(page.title)}</a>'
            )
        parts.append("</div>")
    parts.append('<div class="nav-group"><div class="nav-title">Project</div>')
    parts.append(f'<a href="{REPO_URL}" target="_blank" rel="noopener">GitHub repository ↗</a>')
    parts.append(f'<a href="{REPO_URL}/releases" target="_blank" rel="noopener">Releases ↗</a>')
    parts.append(f'<a href="{REPO_URL}/blob/main/CHANGELOG.md" target="_blank" rel="noopener">Changelog ↗</a>')
    parts.append("</div>")
    return "\n".join(parts)


def header_html(prefix: str, docs: bool) -> str:
    docs_class = "active" if docs else ""
    return f"""<header class="site-header">
  <div class="header-inner">
    <a class="brand" href="{prefix}index.html" aria-label="LingoPack home">
      <span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 28 28" width="26" height="26" fill="none"><rect x="2" y="3" width="24" height="22" rx="6" stroke="currentColor" stroke-width="2"/><path d="M7 9.5h8M7 14h14M7 18.5h10" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="21" cy="9.5" r="2" fill="currentColor"/></svg></span>
      <span>Lingo<span class="brand-accent">Pack</span></span>
    </a>
    <nav class="top-nav" aria-label="Primary">
      <a class="{docs_class}" href="{prefix}docs/getting-started.html">Docs</a>
      <a href="{prefix}docs/languages.html">Languages</a>
      <a href="{prefix}docs/benchmarks.html">Benchmarks</a>
      <a href="{prefix}docs/build-confirmation.html">Build confirmation</a>
    </nav>
    <div class="header-actions">
      <button class="search-open" type="button" data-search-open aria-label="Search documentation"><span class="search-label">Search</span><kbd>⌘K</kbd></button>
      <a class="github-btn" href="{REPO_URL}" target="_blank" rel="noopener" aria-label="LingoPack on GitHub"><svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M12 .5a12 12 0 0 0-3.79 23.39c.6.11.82-.26.82-.58v-2.03c-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.33-1.76-1.33-1.76-1.09-.75.08-.73.08-.73 1.2.08 1.84 1.24 1.84 1.24 1.07 1.83 2.81 1.3 3.5.99.11-.78.42-1.3.76-1.6-2.67-.3-5.47-1.33-5.47-5.94 0-1.31.47-2.38 1.24-3.22-.12-.3-.54-1.52.12-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6.01 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.66.24 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.62-2.81 5.63-5.48 5.93.43.37.81 1.1.81 2.22v3.29c0 .32.22.7.83.58A12 12 0 0 0 12 .5Z"/></svg></a>
      <button class="theme-toggle" type="button" data-theme-toggle aria-label="Toggle color theme"><span class="theme-sun">☀</span><span class="theme-moon">☾</span></button>
      <button class="menu-toggle" type="button" data-menu-toggle aria-label="Toggle navigation"><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
    </div>
  </div>
</header>"""


def docs_page_html(page: Page, body: str, toc: list[tuple[int, str, str]]) -> str:
    prefix = "../"
    toc_items = [
        f'<a class="toc-h{level}" href="#{anchor}">{html.escape(title)}</a>'
        for level, anchor, title in toc
        if level in (2, 3)
    ]
    toc_html = "\n".join(toc_items) if toc_items else '<span class="muted">No headings on this page.</span>'
    index = next((i for i, p in enumerate(PAGE_DEFS) if p.slug == page.slug), 0)
    prev_link = ""
    next_link = ""
    if index > 0:
        prev_page = PAGE_DEFS[index - 1]
        prev_link = f'<a class="pager prev" href="{prev_page.slug}.html"><span>Previous</span><strong>{html.escape(prev_page.title)}</strong></a>'
    if index + 1 < len(PAGE_DEFS):
        next_page = PAGE_DEFS[index + 1]
        next_link = f'<a class="pager next" href="{next_page.slug}.html"><span>Next</span><strong>{html.escape(next_page.title)}</strong></a>'
    description = html.escape(page.description or page.title)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(page.title)} — LingoPack Docs</title>
<meta name="description" content="{description}">
<link rel="icon" type="image/svg+xml" href="{prefix}assets/favicon.svg">
<link rel="stylesheet" href="{prefix}assets/site.css">
<script>try{{const t=localStorage.getItem('lp-theme');if(t)document.documentElement.dataset.theme=t;else if(window.matchMedia('(prefers-color-scheme: dark)').matches)document.documentElement.dataset.theme='dark';}}catch(e){{}}</script>
</head>
<body class="docs-page" data-search-index="{prefix}search-index.json">
{header_html(prefix, True)}
<div class="docs-shell">
  <aside class="sidebar" data-sidebar>
    <div class="sidebar-search"><button type="button" data-search-open>Search docs <kbd>⌘K</kbd></button></div>
    <nav aria-label="Documentation navigation">{nav_html(page.slug, "../")}</nav>
  </aside>
  <main class="docs-main">
    <div class="breadcrumbs"><a href="../index.html">Home</a><span>/</span><a href="getting-started.html">Docs</a><span>/</span><span>{html.escape(page.title)}</span></div>
    <article class="prose">{body}</article>
    <div class="pagers">{prev_link}{next_link}</div>
    <div class="edit-row"><a href="{REPO_URL}/blob/main/{html.escape(str(page.source.resolve().relative_to(ROOT.resolve())))}" target="_blank" rel="noopener">Edit this page on GitHub ↗</a></div>
  </main>
  <aside class="page-toc"><div class="nav-title">On this page</div>{toc_html}</aside>
</div>
<div class="mobile-backdrop" data-backdrop></div>
<div class="search-modal" data-search-modal hidden>
  <div class="search-dialog" role="dialog" aria-modal="true" aria-label="Search documentation">
    <div class="search-input-row"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg><input type="search" placeholder="Search LingoPack docs…" data-search-input autocomplete="off"><button type="button" data-search-close>Esc</button></div>
    <div class="search-results" data-search-results><p class="muted">Type to search commands, flags, languages, and concepts.</p></div>
  </div>
</div>
<footer class="site-footer"><div><span>LingoPack — Build anything. Anywhere.</span><span class="footer-sep">·</span><a href="{REPO_URL}">GitHub</a><span class="footer-sep">·</span><a href="{REPO_URL}/releases">Releases</a><span class="footer-sep">·</span><a href="../index.html">Home</a></div><div class="footer-note">Documentation generated from the repository. Source Markdown remains the source of truth.</div></footer>
<script src="{prefix}assets/highlight.min.js"></script>
<script src="{prefix}assets/highlight-powershell.min.js"></script>
<script src="{prefix}assets/site.js"></script>
</body>
</html>"""


def build(output: Path) -> None:
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    assets = output / "assets"
    assets.mkdir()
    for name in (
        "site.css",
        "site.js",
        "favicon.svg",
        "highlight.min.js",
        "highlight-powershell.min.js",
        "highlight.js.LICENSE.txt",
    ):
        source = ROOT / "website" / "assets" / name
        if not source.exists():
            raise SystemExit(f"missing website asset: {source}")
        shutil.copy2(source, assets / name)
    shutil.copy2(ROOT / "website" / "landing.html", output / "index.html")
    docs_dir = output / "docs"
    docs_dir.mkdir()
    search_index = []
    for page in PAGE_DEFS:
        if not page.source.exists():
            raise SystemExit(f"missing page source: {page.source}")
        markdown = page.source.read_text(encoding="utf-8")
        # Drop a leading H1 from converted repository docs when its duplicate of the nav title;
        # custom pages keep their explicit H1 content.
        body, toc = render_markdown(markdown, page)
        if page.source.is_relative_to(ROOT / "docs") or page.source.name in ("README.md", "FEATURE_MATRIX.md", "benchmark-report.md", "language-compatibility.md"):
            body = f'<p class="doc-kicker">{html.escape(page.category)}</p>' + body
        (docs_dir / f"{page.slug}.html").write_text(docs_page_html(page, body, toc), encoding="utf-8")
        plain = re.sub(r"```[\s\S]*?```", " ", markdown)
        plain = re.sub(r"[#*_`\[\]()>|]", " ", plain)
        plain = re.sub(r"\s+", " ", plain)[:6000]
        search_index.append(
            {
                "title": page.title,
                "slug": f"{page.slug}.html",
                "category": page.category,
                "description": page.description,
                "headings": [t for _, _, t in toc],
                "text": plain,
            }
        )
    (output / "search-index.json").write_text(
        json.dumps(search_index, separators=(",", ":")), encoding="utf-8"
    )
    # 404 page redirects gracefully to the landing page with an explanatory message.
    (output / "404.html").write_text(
        (output / "index.html").read_text(encoding="utf-8").replace(
            "</body>",
            '<script>setTimeout(()=>{location.href="/lingopack/index.html"},50)</script></body>',
        ),
        encoding="utf-8",
    )
    (output / ".nojekyll").write_text("", encoding="utf-8")
    print(f"Built {len(PAGE_DEFS)} docs pages + landing page into {output}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=str(ROOT / "_site"))
    args = parser.parse_args()
    build(Path(args.output).resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
