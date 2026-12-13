"""Stdlib unit tests for scripts/check_docs.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


def _load_check_docs():
    script_path = Path(__file__).resolve().with_name("check_docs.py")
    spec = importlib.util.spec_from_file_location("check_docs", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_docs = _load_check_docs()


def _seed_minimal_site_and_repo(root: Path) -> tuple[Path, Path]:
    site = root / "site"
    (site / "assets" / "branding").mkdir(parents=True, exist_ok=True)
    (site / "assets" / "branding" / "pyrn_logo.png").write_bytes(b"PNG")
    (site / "assets" / "branding" / "pyrn_wordmark.svg").write_text("<svg/>", encoding="utf-8")
    (site / "install.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (site / "install.ps1").write_text("# ps1\n", encoding="utf-8")
    (site / "index.html").write_text(
        '<html><body><h1 id="overview">Overview</h1>'
        '<p>Inline code <code>[!NOTE]</code> is allowed.</p>'
        '<a href="contributing.html#local-gate">Contributing</a>'
        "</body></html>",
        encoding="utf-8",
    )
    (site / "contributing.html").write_text(
        '<html><body><h2 id="local-gate">Local Gate</h2></body></html>',
        encoding="utf-8",
    )
    (site / "security.html").write_text(
        '<html><body><h2 id="model">Model</h2></body></html>',
        encoding="utf-8",
    )
    (site / "changelog.html").write_text(
        '<html><body><h2 id="unreleased">Unreleased</h2></body></html>',
        encoding="utf-8",
    )

    readme = root / "README.md"
    readme.write_text(
        "# pyrn\n\n"
        f"![logo]({check_docs.LOGO_URL})\n\n"
        "See [Overview](https://dariuszpanas.github.io/pyrn/index.html#overview).\n",
        encoding="utf-8",
    )

    docs_dir = root / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "contributing.md").write_text(
        "# Contributing\n\n## A — B\n\nDetails.\n",
        encoding="utf-8",
    )
    (docs_dir / "security.md").write_text("# Security\n", encoding="utf-8")
    changelog_body = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "### Added\n\n"
        "- Feature alpha (`#103`, `#160`).\n\n"
        "### Fixed\n\n"
        "- Fix beta (`#158`).\n\n"
        "## [0.4.0] - 2026-12-04\n\n"
        "### Fixed\n\n"
        "- Prior fix (`#80`).\n"
    )
    (root / "CHANGELOG.md").write_text(
        changelog_body.replace("# Changelog\n\n", "# Changelog\n\nSee [docs](docs/changelog.md).\n\n"),
        encoding="utf-8",
    )
    (docs_dir / "changelog.md").write_text(
        changelog_body + "\n## How entries are organized\n\nNotes.\n",
        encoding="utf-8",
    )
    (root / "CONTRIBUTING.md").write_text(
        "# Contributing\n\n"
        "See [guide](https://dariuszpanas.github.io/pyrn/contributing.html#local-gate) "
        "and [section](docs/contributing.md#a--b).\n",
        encoding="utf-8",
    )
    (root / "SECURITY.md").write_text(
        "# Security\n\n"
        "See [security](https://dariuszpanas.github.io/pyrn/security.html#model) "
        "and [docs/security.md](docs/security.md).\n",
        encoding="utf-8",
    )
    return site, readme


class CheckDocsTests(unittest.TestCase):
    def test_slugify_github_preserves_multi_space_hyphens(self) -> None:
        self.assertEqual(check_docs._slugify_github("A — B"), "a--b")
        self.assertEqual(
            check_docs._slugify_github("Embedding `pyrn-core` [API](embedding.md)"),
            "embedding-pyrn-core-api",
        )

    def test_valid_site_root_docs_and_changelog_parity_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site, readme = _seed_minimal_site_and_repo(root)
            checked = check_docs.check_site(site, readme, root)
            self.assertGreaterEqual(checked, 6)

    def test_unrendered_github_alert_in_html_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site, readme = _seed_minimal_site_and_repo(root)
            (site / "broken.html").write_text(
                "<html><body><blockquote><p>[!NOTE] Raw alert</p></blockquote></body></html>",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"unrendered GitHub alert marker \[!NOTE\]"):
                check_docs.check_site(site, readme, root)

    def test_broken_contributing_link_or_anchor_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site, readme = _seed_minimal_site_and_repo(root)
            (root / "CONTRIBUTING.md").write_text(
                "# Contributing\n\nSee [missing](docs/contributing.md#wrong-anchor).\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"CONTRIBUTING\.md: missing heading anchor"):
                check_docs.check_site(site, readme, root)

    def test_broken_conduct_policy_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site, readme = _seed_minimal_site_and_repo(root)
            (root / "CODE_OF_CONDUCT.md").write_text(
                "# Code of conduct\n\nSee [policy](missing-policy.md).\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, r"CODE_OF_CONDUCT\.md"):
                check_docs.check_site(site, readme, root)

    def test_changelog_parity_detects_missing_unreleased_issue_or_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site, readme = _seed_minimal_site_and_repo(root)
            (root / "CHANGELOG.md").write_text(
                "# Changelog\n\n"
                "## [Unreleased]\n\n"
                "### Added\n\n"
                "- Feature alpha (`#103`).\n\n"
                "### Fixed\n\n"
                "- Fix beta (`#158`).\n\n"
                "## [0.4.0] - 2026-12-04\n\n"
                "### Fixed\n\n"
                "- Prior fix (`#80`).\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"\[Unreleased\] issue references differ"):
                check_docs.check_site(site, readme, root)


if __name__ == "__main__":
    unittest.main()
