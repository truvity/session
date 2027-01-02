# The shared part of the sites

This folder is the same in every site of the family. A change is made in the repository that holds the model (session) and then
copied; nothing here names a project, a path or a number of one.

## Take it over

1. Copy `site/family/` into your repository, and `site/go.mod`, `site/.gitignore`, `site/package.json`, `site/package-lock.json`,
   `site/astro.config.mjs` and `site/src/content.config.ts`.
2. Write `site/project.mjs` (below) and your own front page, `site/src/pages/index.astro`.
3. Keep `docs/` plain GitHub Markdown, with a menu in `docs/.nav.yaml`: every page has a line there or stands in `docs.leftOut`.
   `CHANGELOG.md` becomes a page too, and the build fails without its line: `- Changelog: changelog.md` (no such file stands in
   `docs/`).
4. If you replace an old site, build it once, keep its addresses with
   `node family/scripts/list-addresses.mjs <old built site> > addresses.json`, and name the file in `project.mjs`.

## project.mjs

| Key | What |
|---|---|
| `name`, `sentence`, `sign`, `colours` | Your entry of `family.mjs`, spread into the file: `...family.audit`. |
| `repository`, `branch` | The repository on GitHub; links to files with no page lead there. `branch` defaults to `master`. |
| `site`, `base` | Where the site is: `https://example.github.io`, `/name`. |
| `social` | The picture of a shared link (1200 x 630), from `site/`. Not needed when `public/assets/social.png` exists. |
| `docs.source`, `docs.changelog`, `docs.menu` | Paths from `site/`: `../docs`, `../CHANGELOG.md`, `../docs/.nav.yaml`. A changelog that the repository does not keep (one that is made before the build) has no edit link; a link to `CHANGELOG.md` still goes to the changelog page. |
| `docs.changelogPage` | The name of the changelog's page and of its menu line. Defaults to `changelog.md`. |
| `docs.front` | The page of `docs/` that the front page replaces (`README.md`). |
| `docs.leftOut` | Folders (`decisions/`) and files (`spike-*.md`) that are no pages. A link or a menu line to one goes to GitHub. |
| `docs.descriptions` | Page path to the words a search engine shows. A page that is not here gets its first sentences; one with none fails. |
| `docs.release` | The pattern of a release's heading, if yours differs from `## v1.2.3` or `## v1.2.3 - 2027-01-02`. |
| `docs.drawings` | The folder of `docs/` whose SVG files go into the page itself. Defaults to `images`. |
| `forwards` | Old address to new address. The old one keeps working, with its `#fragment`. |
| `addresses` | The list of the old site's addresses, from `site/`. Not named: nothing is checked. |
| `addressExceptions` | `"page#old-id": "page#new-id"`, each one by name. |
| `neighbour` | Below. |

## Drawings

`![what it shows](images/name.svg)`, alone on its line, puts the file into the page, and `name-upright.svg`, when it exists, takes
its place on a narrow screen. The words in `[]` are required: they are what a reader who does not see the drawing gets.

- The colours for GitHub stand in `<style data-standalone="">`, which the build removes. Write the attribute with `=""`: a bare
  `data-standalone` is not well-formed XML, and the file then shows nothing as a picture on GitHub.
- The build fails on a file that is not well-formed XML, on a selector in another `<style>` that does not begin with the id of the
  root, on `script`, `foreignObject`, an event attribute or an address on another host, and on an id that a page has twice.
- The colours in the page are the properties `--dg-*` of `styles/tokens.css`. `neighbour: 'audit'` in `project.mjs` names the
  project whose colour fills a neighbour's part (quota's without it).

## The build

`npm ci --ignore-scripts`, then `npm run build`: `prepare.mjs` (docs to pages, menu, newest release), `astro build`, `postbuild.mjs`
(forward pages, `sitemap.xml`), `check-dist.mjs` (links, fragments, other hosts, titles, descriptions, social tags, sitemap) and
`check-addresses.mjs` (nothing of `addresses.json` is gone). `npm test` runs the tests of these scripts
(by hand: `node --test 'family/scripts/*.test.mjs'`).

The packages that the scripts of this folder need are `yaml`, `parse5`, `saxes`, `github-slugger` and `mermaid`.
