"""What the website needs beside MkDocs (mkdocs.yaml, `hooks`).

- The changelog is a page, made from CHANGELOG.md at the root of the repository, so there is no copy of it. Its nested lists are
  indented as the site's Markdown wants them.
- The start page names the newest release of CHANGELOG.md.
- A relative Markdown link that works on GitHub works here (a link in raw HTML is not looked at): a link to a file with no page on the site (source code, a chart, an archived
  record) goes to that file on GitHub, and a link to a file that does not exist fails the strict build.
- The decision records are pages only when the setting `extra.decision_pages` is on. While it is off, the menu links to GitHub.
- Every page has its first heading as its title and a description.
- The word atoom on the start page becomes a link only when the setting `extra.atoom_link` is on. While it is off, the build fails
  on any link to that site.
- The build fails when the HTML of a page or a stylesheet would load something from another host. Scripts and the inside of an SVG
  are not looked at.
"""

import logging
import posixpath
import re
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from mkdocs.exceptions import PluginError
from mkdocs.structure.files import File

# A logger under "mkdocs", so that a warning here counts in strict mode.
log = logging.getLogger("mkdocs.hooks.session")

CHANGELOG = "changelog.md"
DECISIONS = "decisions/"
NAV = ".nav.yaml"
NAV_DECISIONS = "- Decision records: decisions\n"
MERMAID = {"mermaid.min.js": "assets/mermaid.min.js", "mermaid.LICENSE.txt": "assets/mermaid.LICENSE.txt"}

# A code span (group 1), which is left as it is, or the target and the anchor of a link (groups 2 and 3).
LINK = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)|\]\(([^)\s#]+)(#[^)\s]*)?\)")
FENCE = re.compile(r"^\s*(```+|~~~+)")
ATOOM = re.compile(r"<!-- atoom-link -->(.*?)<!-- /atoom-link -->")
# What stands between these reads on GitHub as it is. The site puts the newest release of CHANGELOG.md there.
NEWEST = re.compile(r"<!-- newest-release -->(.*?)<!-- /newest-release -->")
# A release's heading in CHANGELOG.md. Not every one has a date.
RELEASE = re.compile(r"^## v(\d+\.\d+\.\d+)(?: - (\d{4}-\d\d-\d\d))?\s*$", re.M)
ITEM = re.compile(r"( *)([-*+]|\d+\.) +")


def widen_lists(markdown):
    """Indents nested lists by four spaces a level: GitHub reads two, the site's Markdown does not. Fences are left as they are."""
    out, fence, levels = [], None, []  # levels: the source indentation of each open list item
    for line in markdown.split("\n"):
        mark = FENCE.match(line)
        if fence is not None:
            if mark and mark[1].startswith(fence):
                fence = None
        elif mark:
            fence = mark[1]
        elif line.strip():
            indent = len(line) - len(line.lstrip(" "))
            if item := ITEM.match(line):
                while levels and levels[-1] >= indent:
                    levels.pop()
                line = "    " * len(levels) + line.lstrip(" ")
                levels.append(indent)
            else:
                # Text that goes on under an item, or ends the lists.
                while levels and levels[-1] >= indent:
                    levels.pop()
                if levels:
                    line = "    " * len(levels) + line.lstrip(" ")
        out.append(line)
    return "\n".join(out)


def newest_release(config):
    """The newest release of CHANGELOG.md, as Markdown: its version, and its date where the heading has one."""
    text = (Path(config.config_file_path).parent / "CHANGELOG.md").read_text(encoding="utf-8")
    m = RELEASE.search(text)
    if not m:
        log.warning("CHANGELOG.md has no heading of a release")
        return "The newest release"
    words = f"[Version {m[1]}]({config.repo_url.rstrip('/')}/releases/tag/v{m[1]})"
    if m[2]:
        day = date.fromisoformat(m[2])
        words += f" of {day.day} {day:%B %Y}"
    return words


def on_files(files, config):
    root = Path(config.config_file_path).parent
    content = widen_lists((root / "CHANGELOG.md").read_text(encoding="utf-8"))
    page = File.generated(config, CHANGELOG, content=content)
    page.edit_uri = "../CHANGELOG.md"  # MkDocs joins it to its own edit_uri, edit/master/docs/
    files.append(page)
    for name, uri in MERMAID.items():
        files.append(File.generated(config, uri, abs_src_path=str(root / "dist/site-tools" / name)))

    decisions = config.extra["decision_pages"]
    if not decisions:
        for file in [f for f in files if f.src_uri.startswith(DECISIONS)]:
            files.remove(file)
        nav = files.get_file_from_path(NAV)
        if nav.content_string.count(NAV_DECISIONS) != 1:
            log.warning("docs/%s has no line '%s'", NAV, NAV_DECISIONS.strip())
        index = f"{config.repo_url.rstrip('/')}/blob/master/docs/{DECISIONS}README.md"
        nav.content_string = nav.content_string.replace(NAV_DECISIONS, f"- Decision records (GitHub): {index}\n")

    for uri in config.extra["descriptions"]:
        if uri.startswith(DECISIONS) and not decisions:
            continue
        if files.get_file_from_path(uri) is None:
            log.warning("mkdocs.yaml describes the page '%s', which does not exist", uri)
    return files


def on_page_markdown(markdown, page, config, files):
    uri = page.file.src_uri
    if uri == "README.md":
        markdown, places = ATOOM.subn(
            lambda m: f"[{m[1]}]({config.extra['atoom_url']})" if atoom_link(config) else m[1], markdown
        )
        if places != 1:
            log.warning("docs/README.md has %d places for the link to atoom, want 1", places)
        markdown, places = NEWEST.subn(lambda m: newest_release(config), markdown)
        if places != 1:
            log.warning("docs/README.md has %d places for the newest release, want 1", places)
    if uri in ("README.md", CHANGELOG):
        # A tab of one page: the menu beside it would hold only the page itself.
        page.meta.setdefault("hide", ["navigation"])
    page.meta.setdefault("title", first_heading(markdown) or page.title)
    page.meta.setdefault("description", config.extra["descriptions"].get(uri) or describe(markdown, uri, page.meta["title"]))
    return fix_links(markdown, uri, config, files)


def atoom_link(config):
    return str(config.extra["atoom_link"]).lower() == "true"


# Links


def fix_links(markdown, uri, config, files):
    root = Path(config.config_file_path).parent
    # Where the page's source lies in the repository: its relative links start there.
    source = "CHANGELOG.md" if uri == CHANGELOG else f"docs/{uri}"

    def fix(m):
        if m[1]:
            return m[0]
        target, anchor = m[2], m[3] or ""
        if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith("/"):
            return m[0]
        path = posixpath.normpath(posixpath.join(posixpath.dirname(source), target))
        if path.startswith("..") or not (root / path).exists():
            log.warning("'%s' links to '%s', and the repository has no such file", source, target)
            return m[0]
        here = site_page(path, root, files)
        if here:
            return f"]({posixpath.relpath(here, posixpath.dirname(uri) or '.')}{anchor})"
        kind = "tree" if (root / path).is_dir() else "blob"
        return f"]({config.repo_url.rstrip('/')}/{kind}/master/{path}{anchor})"

    out, fence = [], None
    for line in markdown.split("\n"):
        mark = FENCE.match(line)
        if mark and fence is None:
            fence = mark[1]
        elif mark and mark[1].startswith(fence):
            fence = None
        elif fence is None:
            line = LINK.sub(fix, line)
        out.append(line)
    return "\n".join(out)


def site_page(path, root, files):
    """The page of the site that shows this file of the repository, or None."""
    if path == "CHANGELOG.md":
        return CHANGELOG
    if path != "docs" and not path.startswith("docs/"):
        return None
    if (root / path).is_dir():
        path += "/README.md"
    inside = path.removeprefix("docs/")
    file = files.get_file_from_path(inside)
    return inside if file is not None and not file.inclusion.is_excluded() else None


# Titles and descriptions


def plain(text):
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    return " ".join(re.sub(r"[`*]", "", text).split())


def first_heading(markdown):
    m = re.search(r"^# +(.+)$", markdown, re.M)
    return plain(m[1]) if m else None


def describe(markdown, uri, title):
    if re.match(r"decisions/\d{4}-", uri):
        return f"Decision record {title}"
    for block in re.split(r"\n\s*\n", markdown):
        if re.match(r"\s*[A-Za-z`*\[]", block):
            text = plain(block)
            return text if len(text) <= 160 else text[:157].rsplit(" ", 1)[0] + "..."
    return title


# The built site: nothing from another host, and no link that the setting has switched off

LOADING_RELS = {"stylesheet", "icon", "preload", "modulepreload", "prefetch", "preconnect", "dns-prefetch", "manifest"}
ELSEWHERE = re.compile(r"^\s*(https?:)?//", re.I)
CSS_ELSEWHERE = re.compile(r"(@import\s*|url\()\s*[\"']?\s*(https?:)?//[^\"')]+", re.I)


class Page(HTMLParser):
    """What a page makes the browser fetch from another host, and what it links to."""

    def __init__(self, html):
        super().__init__()
        self.loads = []
        self.links = []
        self.in_style = False
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = {k: v or "" for k, v in attrs}
        self.in_style = tag == "style"
        self.links += [attrs[a] for a in ("href", "xlink:href", "action") if a in attrs]
        urls = [attrs.get(a, "") for a in ("src", "poster")] + attrs.get("srcset", "").split(",")
        if tag == "link" and LOADING_RELS & set(attrs.get("rel", "").lower().split()):
            urls.append(attrs.get("href", ""))
        if tag == "object":
            urls.append(attrs.get("data", ""))
        self.loads += [u for u in urls if ELSEWHERE.match(u)]
        self.loads += [m[0] for m in CSS_ELSEWHERE.finditer(attrs.get("style", ""))]
        # The theme's script asks api.github.com about the repository for this element (theme/partials/source.html).
        if attrs.get("data-md-component") == "source":
            self.loads.append("api.github.com (data-md-component=source)")

    def handle_endtag(self, tag):
        self.in_style = False

    def handle_data(self, data):
        if self.in_style:
            self.loads += [m[0] for m in CSS_ELSEWHERE.finditer(data)]


def on_post_build(config):
    atoom = urlsplit(config.extra["atoom_url"]).hostname
    loads, links = [], []
    for file in sorted(Path(config.site_dir).rglob("*")):
        name = file.relative_to(config.site_dir)
        if file.suffix == ".html":
            page = Page(file.read_text(encoding="utf-8"))
            loads += [f"{name}: {url}" for url in page.loads]
            hosts = [(url, (urlsplit(url.strip()).hostname or "").lower()) for url in page.links]
            links += [f"{name}: {url}" for url, host in hosts if host == atoom or host.endswith("." + atoom)]
        elif file.suffix == ".css":
            loads += [f"{name}: {m[0]}" for m in CSS_ELSEWHERE.finditer(file.read_text(encoding="utf-8"))]
    if loads:
        raise PluginError("the site would load from another host:\n  " + "\n  ".join(loads))
    if links and not atoom_link(config):
        raise PluginError(f"the setting atoom_link is off, and the site links to {atoom}:\n  " + "\n  ".join(links))
