"""Check built documentation, root Markdown guides, and changelog parity.

Pure Python standard library only (no third-party dependencies).
"""

from __future__ import annotations

import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

SITE = "https://dariuszpanas.github.io/pyrn/"
SITE_PREFIX = "/pyrn/"
GITHUB_REPO_BLOB_PREFIX = "https://github.com/dariuszpanas/pyrn/blob/main/"
GITHUB_REPO_TREE_PREFIX = "https://github.com/dariuszpanas/pyrn/tree/main/"
LOGO_REL = Path("assets/branding/pyrn_logo.png")
WORDMARK_REL = Path("assets/branding/pyrn_wordmark.svg")
INSTALL_SH_REL = Path("install.sh")
INSTALL_PS1_REL = Path("install.ps1")
LOGO_URL = f"{SITE}assets/branding/pyrn_logo.png"
ROOT_DOC_NAMES = ("CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md")

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_MD_LINK_RE = re.compile(r"(!?)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_MD_REF_DEF_RE = re.compile(r"^\s*\[[^\]]+\]:\s*<?(\S+?)>?(?:\s|$)")
_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_RELEASE_HEADING_RE = re.compile(r"^##\s+(\[[^\]]+\].*?)\s*$")
_SUBSECTION_HEADING_RE = re.compile(r"^###\s+(.+?)\s*$")
_ISSUE_REF_RE = re.compile(r"#(\d+)\b")
_RAW_GITHUB_ALERT_RE = re.compile(r"\[!(?:NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]")
_IGNORED_ALERT_TAGS = frozenset({"code", "pre", "script", "style", "textarea"})


class HtmlLinkParser(HTMLParser):
    """Collect element IDs, anchor hrefs, image sources, and raw GitHub alert tokens."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.images: list[str] = []
        self.anchors: set[str] = set()
        self.raw_alerts: list[str] = []
        self._ignored_text_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in _IGNORED_ALERT_TAGS:
            self._ignored_text_depth += 1
        attributes = dict(attrs)
        if anchor := attributes.get("id"):
            self.anchors.add(anchor)
        if tag_lower == "a":
            href = (attributes.get("href") or "").strip()
            if href:
                self.links.append(href)
        elif tag_lower == "img":
            src = (attributes.get("src") or "").strip()
            if src:
                self.images.append(src)
                self.links.append(src)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in _IGNORED_ALERT_TAGS and self._ignored_text_depth > 0:
            self._ignored_text_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._ignored_text_depth == 0:
            for match in _RAW_GITHUB_ALERT_RE.finditer(data):
                self.raw_alerts.append(match.group(0))


def _slugify_github(heading: str) -> str:
    """Compute GitHub Markdown heading anchor slug (preserving multi-space hyphens)."""
    cleaned = re.sub(r"`([^`]*)`", r"\1", heading)
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cleaned)
    cleaned = cleaned.strip().lower().replace("\t", " ")
    cleaned = re.sub(r"[^\w -]", "", cleaned)
    cleaned = cleaned.replace(" ", "-")
    return cleaned


def extract_markdown_links(markdown_text: str) -> tuple[list[str], list[str], set[str]]:
    """Extract links, images, and heading anchors from Markdown outside code blocks."""
    links: list[str] = []
    images: list[str] = []
    anchors: set[str] = set()
    slug_counts: dict[str, int] = {}

    in_fence = False
    fence_char = ""
    fence_len = 0
    non_code_lines: list[str] = []

    for line in markdown_text.splitlines():
        fence_match = _FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                continue
        if in_fence:
            continue

        if heading_match := _MD_HEADING_RE.match(line):
            base_slug = _slugify_github(heading_match.group(2))
            count = slug_counts.get(base_slug, 0)
            slug_counts[base_slug] = count + 1
            anchors.add(base_slug if count == 0 else f"{base_slug}-{count}")

        stripped = _INLINE_CODE_RE.sub("", line)
        non_code_lines.append(stripped)

        if ref_match := _MD_REF_DEF_RE.match(stripped):
            links.append(ref_match.group(1))

        for match in _MD_LINK_RE.finditer(stripped):
            is_image = match.group(1) == "!"
            target = match.group(2).strip("<>")
            if is_image:
                images.append(target)
            links.append(target)

    # Also inspect raw HTML <a> / <img> tags in Markdown outside code blocks.
    html_parser = HtmlLinkParser()
    html_parser.feed("\n".join(non_code_lines))
    anchors.update(html_parser.anchors)
    links.extend(html_parser.links)
    images.extend(html_parser.images)

    return links, images, anchors


# Backwards-compatible alias for existing callers.
extract_readme_links = extract_markdown_links


def _parse_changelog_structure(
    markdown_text: str,
) -> tuple[list[tuple[str, list[str]]], set[str]]:
    """Extract `(release_heading, subsection_headings)` list and `[Unreleased]` `#NNN` set."""
    sections: list[tuple[str, list[str]]] = []
    current_release: str | None = None
    current_subsections: list[str] = []
    unreleased_issues: set[str] = set()

    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in markdown_text.splitlines():
        fence_match = _FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                continue
        if in_fence:
            continue

        if rel_match := _RELEASE_HEADING_RE.match(line):
            if current_release is not None:
                sections.append((current_release, current_subsections))
            current_release = rel_match.group(1).strip()
            current_subsections = []
            continue

        if line.startswith("## "):
            if current_release is not None:
                sections.append((current_release, current_subsections))
            current_release = None
            current_subsections = []
            continue

        if current_release is None:
            continue

        if sub_match := _SUBSECTION_HEADING_RE.match(line):
            current_subsections.append(sub_match.group(1).strip())
            continue

        if current_release == "[Unreleased]":
            for issue_match in _ISSUE_REF_RE.finditer(line):
                unreleased_issues.add(f"#{issue_match.group(1)}")

    if current_release is not None:
        sections.append((current_release, current_subsections))

    return sections, unreleased_issues


def check_changelog_parity(root_changelog: Path, docs_changelog: Path) -> None:
    """Verify release/subsection headings and `[Unreleased]` issue refs match across changelogs."""
    root_sections, root_unreleased = _parse_changelog_structure(
        root_changelog.read_text(encoding="utf-8")
    )
    docs_sections, docs_unreleased = _parse_changelog_structure(
        docs_changelog.read_text(encoding="utf-8")
    )

    root_releases = [rel for rel, _ in root_sections]
    docs_releases = [rel for rel, _ in docs_sections]
    if root_releases != docs_releases:
        raise ValueError(
            "CHANGELOG.md and docs/changelog.md release headings differ: "
            f"{root_releases} != {docs_releases}"
        )

    for (rel, root_subs), (_, docs_subs) in zip(root_sections, docs_sections, strict=True):
        if root_subs != docs_subs:
            raise ValueError(
                f"CHANGELOG.md and docs/changelog.md subsections differ under ## {rel}: "
                f"{root_subs} != {docs_subs}"
            )

    if root_unreleased != docs_unreleased:
        only_root = sorted(root_unreleased - docs_unreleased)
        only_docs = sorted(docs_unreleased - root_unreleased)
        raise ValueError(
            "CHANGELOG.md and docs/changelog.md ## [Unreleased] issue references differ "
            f"(only in CHANGELOG.md: {only_root}; only in docs/changelog.md: {only_docs})"
        )


def _resolve_site_target(
    site: Path,
    source_label: str,
    source_url: str,
    link: str,
    pages: dict[Path, HtmlLinkParser],
) -> bool:
    """Validate one link if it resolves inside SITE; return True if checked."""
    if link.startswith(("mailto:", "javascript:", "data:", "tel:")):
        return False

    resolved = urljoin(source_url, link)
    if not resolved.startswith(SITE):
        return False

    url = urlsplit(resolved)
    local = unquote(url.path.removeprefix(SITE_PREFIX))
    target = (site / local).resolve()

    if not target.is_relative_to(site):
        raise ValueError(f"{source_label}: link escapes site root: {link}")
    if target.is_dir():
        target /= "index.html"
    if not target.is_file():
        raise ValueError(f"{source_label}: missing link target '{link}' -> {target}")

    if url.fragment and target in pages:
        fragment = unquote(url.fragment)
        if fragment not in pages[target].anchors:
            raise ValueError(f"{source_label}: missing fragment '#{fragment}' in {link}")
    return True


def _validate_repo_target(
    repo_root: Path,
    source_label: str,
    base_dir: Path,
    rel_url_path: str,
    fragment: str,
    link: str,
    md_anchor_cache: dict[Path, set[str]],
) -> None:
    """Verify a repository-relative or GitHub `main` blob/tree target and optional `.md` anchor."""
    target = (base_dir / unquote(rel_url_path)).resolve()
    if not target.is_relative_to(repo_root):
        raise ValueError(f"{source_label}: link escapes repository root: {link}")
    if not target.exists():
        raise ValueError(f"{source_label}: missing repository link target '{link}' -> {target}")
    if fragment and target.is_file() and target.suffix.lower() == ".md":
        anchors = md_anchor_cache.get(target)
        if anchors is None:
            _, _, anchors = extract_markdown_links(target.read_text(encoding="utf-8"))
            md_anchor_cache[target] = anchors
        frag = unquote(fragment)
        if frag not in anchors:
            raise ValueError(f"{source_label}: missing heading anchor '#{frag}' in {link}")


def _check_root_markdown_doc(
    repo_root: Path,
    site: Path,
    doc_path: Path,
    pages: dict[Path, HtmlLinkParser],
    md_anchor_cache: dict[Path, set[str]],
) -> int:
    """Validate internal anchors, relative repo links, and site/GitHub URLs in a root `.md` file."""
    label = doc_path.relative_to(repo_root).as_posix()
    text = doc_path.read_text(encoding="utf-8")
    links, _, anchors = extract_markdown_links(text)
    md_anchor_cache[doc_path.resolve()] = anchors
    checked = 0

    for link in links:
        if link.startswith(("mailto:", "tel:")):
            continue
        if link.startswith("#"):
            frag = unquote(link[1:])
            if frag not in anchors:
                raise ValueError(f"{label}: missing internal heading anchor: {link}")
            checked += 1
            continue

        parsed_url = urlsplit(link)
        if parsed_url.scheme:
            if parsed_url.scheme != "https" or not parsed_url.netloc:
                raise ValueError(f"{label} requires HTTPS external links: {link}")
            if _resolve_site_target(site, label, SITE, link, pages):
                checked += 1
                continue
            no_frag = link.split("#", 1)[0]
            for prefix in (GITHUB_REPO_BLOB_PREFIX, GITHUB_REPO_TREE_PREFIX):
                if no_frag.startswith(prefix):
                    rel_repo = no_frag.removeprefix(prefix)
                    _validate_repo_target(
                        repo_root,
                        label,
                        repo_root,
                        rel_repo,
                        parsed_url.fragment,
                        link,
                        md_anchor_cache,
                    )
                    checked += 1
                    break
            continue

        if link.startswith("//"):
            raise ValueError(f"{label} requires explicit HTTPS links: {link}")

        _validate_repo_target(
            repo_root,
            label,
            doc_path.parent,
            parsed_url.path,
            parsed_url.fragment,
            link,
            md_anchor_cache,
        )
        checked += 1

    return checked


def check_site(site: Path, readme: Path, repo_root: Path | None = None) -> int:
    """Verify built HTML links/anchors/alerts, root Markdown docs, and changelog parity."""
    site = site.resolve()
    readme = readme.resolve()
    resolved_root = repo_root.resolve() if repo_root is not None else readme.parent
    pages: dict[Path, HtmlLinkParser] = {}

    for path in sorted(site.rglob("*.html")):
        parsed = HtmlLinkParser()
        parsed.feed(path.read_text(encoding="utf-8"))
        resolved_page = path.resolve()
        if parsed.raw_alerts:
            rel_page = resolved_page.relative_to(site).as_posix()
            raise ValueError(
                f"{rel_page}: unrendered GitHub alert marker {parsed.raw_alerts[0]} in built HTML "
                "(use Zensical '!!! note' / '!!! warning' admonitions instead)"
            )
        pages[resolved_page] = parsed

    if not pages:
        raise ValueError("build the documentation before checking links (no HTML files in site/)")

    for asset_rel in (LOGO_REL, WORDMARK_REL, INSTALL_SH_REL, INSTALL_PS1_REL):
        asset_path = (site / asset_rel).resolve()
        if not asset_path.is_file() or asset_path.stat().st_size == 0:
            raise ValueError(f"missing or empty site asset in built site: {asset_path}")

    checked = 0
    md_anchor_cache: dict[Path, set[str]] = {}

    # 1. Validate every internal link and fragment anchor across all site/**/*.html pages.
    for path, page in pages.items():
        relative = path.relative_to(site).as_posix()
        source_url = urljoin(SITE, relative)
        for link in page.links:
            if _resolve_site_target(site, relative, source_url, link, pages):
                checked += 1

    # 2. Validate README.md links, anchors, and public logo URL.
    readme_text = readme.read_text(encoding="utf-8")
    readme_links, readme_images, readme_anchors = extract_markdown_links(readme_text)
    md_anchor_cache[readme] = readme_anchors

    if LOGO_URL not in readme_images:
        raise ValueError(f"README.md must reference the public logo image: {LOGO_URL}")

    for link in readme_links:
        if link.startswith("#"):
            frag = unquote(link[1:])
            if frag not in readme_anchors:
                raise ValueError(f"README.md: missing internal heading anchor: {link}")
            checked += 1
            continue
        parsed_url = urlsplit(link)
        if parsed_url.scheme != "https" or not parsed_url.netloc:
            raise ValueError(f"README.md requires absolute HTTPS links: {link}")
        if _resolve_site_target(site, "README.md", SITE, link, pages):
            checked += 1
            continue
        no_frag = link.split("#", 1)[0]
        for prefix in (GITHUB_REPO_BLOB_PREFIX, GITHUB_REPO_TREE_PREFIX):
            if no_frag.startswith(prefix):
                rel_repo = no_frag.removeprefix(prefix)
                _validate_repo_target(
                    resolved_root,
                    "README.md",
                    resolved_root,
                    rel_repo,
                    parsed_url.fragment,
                    link,
                    md_anchor_cache,
                )
                checked += 1
                break

    # 3. Validate root repository guides (CONTRIBUTING.md, SECURITY.md, CHANGELOG.md) when present.
    for doc_name in ROOT_DOC_NAMES:
        doc_path = resolved_root / doc_name
        if doc_path.is_file():
            checked += _check_root_markdown_doc(
                resolved_root, site, doc_path, pages, md_anchor_cache
            )

    # 4. Verify CHANGELOG.md and docs/changelog.md heading and [Unreleased] issue parity when present.
    root_changelog = resolved_root / "CHANGELOG.md"
    docs_changelog = resolved_root / "docs" / "changelog.md"
    if root_changelog.is_file() and docs_changelog.is_file():
        check_changelog_parity(root_changelog, docs_changelog)

    return checked


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    try:
        count = check_site(root / "site", root / "README.md", root)
    except ValueError as err:
        print(f"docs check failed: {err}", file=sys.stderr)
        return 1
    print(
        f"Checked {count} documentation and repository Markdown links "
        f"(logo verified at site/{LOGO_REL.as_posix()})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
