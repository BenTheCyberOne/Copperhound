"""MkDocs hooks for the documentation website (see mkdocs.yml).

The docs are written to read well on GitHub and in the app's Help panel, so
the website needs two small adjustments:

* the README becomes the home page (its `docs/...` links made relative);
* links to files outside docs/ (README, CHANGELOG, scripts, deploy, ...) and
  links to folders point at GitHub instead of a page that does not exist.
"""

import posixpath
import re
from pathlib import Path

from mkdocs.structure.files import File

BLOB = "https://github.com/BenTheCyberOne/Copperhound/blob/main/"
TREE = "https://github.com/BenTheCyberOne/Copperhound/tree/main/"
ROOT = Path(__file__).resolve().parent.parent

# A Markdown link or image target: ](target) or ](target "title").
LINK = re.compile(r"\]\((?P<target>[^)\s]+)(?P<rest>[^)]*)\)")
# An HTML src/href attribute.
ATTR = re.compile(r'(?P<attr>(?:src|href)=")(?P<target>[^"]+)"')


def _is_external(target: str) -> bool:
    return target.startswith(("http://", "https://", "mailto:", "#"))


def _from_readme(target: str) -> str:
    """README links are relative to the repository root."""
    if _is_external(target):
        return target
    if target.startswith("docs/"):
        return target[len("docs/"):]
    return BLOB + target


def _from_docs(target: str, src: str) -> str:
    """Links in docs/ (or docs/research/) that climb out of docs/, or that name a
    folder (the site has no folder pages), go to GitHub."""
    if _is_external(target):
        return target
    if target.endswith("/"):
        folder = posixpath.normpath(posixpath.join("docs", posixpath.dirname(src), target))
        return TREE + folder + "/"
    up = "../" * (src.count("/") + 1)
    if target.startswith(up):
        return BLOB + target[len(up):]
    return target


def on_files(files, config):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    files.append(File.generated(config, "index.md", content=readme))
    return files


def on_page_markdown(markdown, page, config, files):
    src = page.file.src_uri
    if src == "index.md":
        fix = _from_readme
    else:
        fix = lambda t: _from_docs(t, src)  # noqa: E731
    markdown = LINK.sub(lambda m: f"]({fix(m.group('target'))}{m.group('rest')})", markdown)
    markdown = ATTR.sub(lambda m: f'{m.group("attr")}{fix(m.group("target"))}"', markdown)
    return markdown
