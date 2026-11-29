# keylatch landing site

A small static site built with [Astro](https://astro.build). It is separate from `web/` (the product UI) and from the docs in `docs/`. It loads no third-party scripts, fonts, players or analytics. The only JavaScript is two small inline first-party scripts: the copy buttons and the download page's platform highlight.

The look follows the product UI in `web/`: the teal primary on slate from `web/src/styles/index.css`, the logo from `web/src/components/KeylatchLogo.tsx`, and Space Grotesk. The font is bundled from the `@fontsource-variable/space-grotesk` package and served from this site, not from a font CDN.

## Build

Requires Bun (the version in `packageManager`) and Node.js 22.23 or newer.

```bash
cd site
bun install --frozen-lockfile
bun run check          # astro check
bun run build          # writes static files to site/dist
bun run check:origins  # fails if dist references any origin except the docs and GitHub
```

`bun run dev` serves the site locally with live reload and the [Agentation](https://www.npmjs.com/package/agentation) annotation toolbar, which posts notes to `http://localhost:4747`. Builds never include the toolbar or React. Set `ASTRO_TELEMETRY_DISABLED=1` to turn off Astro's telemetry; CI does.

## Layout

| Path | What it is |
|------|------------|
| `src/layouts/Base.astro` | Shared head, header, footer and global styles |
| `src/pages/index.astro` | The landing page and its section order |
| `src/pages/how-it-works.astro`, `security.astro`, `integrations.astro`, `compare.astro`, `faq.astro` | Subpages; the home page links to each from a short teaser |
| `src/components/PageHero.astro` | The title block at the top of each subpage |
| `src/pages/download.astro` | The download page: one card per platform, the desktop app status, and how to verify a release |
| `src/components/DemoVideo.astro` | The demo video slot (`DEMO-VIDEO-SLOT`) |
| `src/components/Logo.astro` | The keylatch logo (same SVG as the product UI) |
| `src/components/InstallPaths.astro` | The three install cards: Container + CLI, CLI only, App |
| `src/components/LogoStrip.astro` | Provider logo ticker (logos copied from `web/public/logos`) |
| `src/components/Problem.astro`, `HowItWorks.astro` | The problem and the agent → gateway → vault reference → provider flow |
| `src/components/Compare.astro` | keylatch next to a .env file, a vault CLI and an MCP gateway |
| `src/components/CopyCommand.astro` | An install command with a copy button (small inline script; the command stays selectable without it) |
| `src/components/Features.astro` | Feature tiles that stack while scrolling (CSS `position: sticky`) |
| `src/components/Benefits.astro` | The three benefits, with inline SVG icons |
| `src/components/Boundary.astro`, `Faq.astro`, `CtaBand.astro`, `SiteFooter.astro` | Security note, FAQ (native `<details>`, animated with CSS), closing call to action, footer |
| `src/dev/agentation.ts` | Dev-only annotation toolbar (loaded only by `astro dev`) |
| `src/pages/404.astro`, `robots.txt.ts` | Not-found page (not indexed) and `robots.txt` |
| `src/data/faq.ts`, `software.ts` | FAQ answers shared by the FAQ sections and their structured data; the schema.org description of keylatch |
| `links.mjs` | Every outbound link, the site's own address (`SITE_URL`) and the origins the origin check allows |
| `public/og.png`, `public/apple-touch-icon.png` | Share image (1200×630) and home-screen icon |
| `public/poster.svg` | Poster shown before the video plays, or instead of it |
| `public/video/` | The video file slot |

To point the docs links at a docs domain, change `DOCS_BASE` in `links.mjs`. The origin check picks up the new origin from the same file. 

## Demo video

`DemoVideo.astro` checks at build time whether `public/video/demo.mp4` exists:

- **Present:** the page plays it in a native `<video>` element served from this site, with `public/poster.svg` as the poster.
- **Missing:** the page shows the poster.

The video plays muted and looping, with no controls. The frame sits flat at the top of the page and tilts back as the page scrolls, using CSS scroll-driven animation; browsers without it, and visitors who prefer reduced motion, see it flat.

The build passes either way, so the video can land after the site.

To add it:

1. Export an H.264/AAC MP4, 1280×720, at most **25 MB** (aim for under 10 MB; most static hosts cap single files around 25 MB, and a smaller file starts faster). Run it through `ffmpeg -movflags +faststart` so playback starts before the download finishes.
2. Save it as `site/public/video/demo.mp4`. Replace `public/poster.svg` with a frame from the video if you like (a `poster.jpg` works too; update the path in `DemoVideo.astro`).
3. Commit it. `.gitignore` ignores `public/video/*` so nothing lands by accident; add it with `git add -f site/public/video/demo.mp4`.

**Git LFS:** not needed for a single file under 25 MB. If the video grows past that, or gets replaced often, track it with Git LFS (`git lfs track "site/public/video/*.mp4"`) and make sure the deploy host fetches LFS objects during the build.

## Deploy

The output is plain static files; any static host works.

- **Build command:** `bun install --frozen-lockfile && bun run build` (run in `site/`)
- **Output directory:** `site/dist`
- **Host requirements:** serves `index.html` for `/` and `name.html` for `/name` (pages are built as `how-it-works.html` and linked without a trailing slash), serves `404.html` for unknown paths, serves `.mp4` with `Content-Type: video/mp4` and supports HTTP range requests (needed for seeking in the video). No server-side code or redirects are needed.

### Search and sharing

Every page has its own title, description, Open Graph and Twitter card tags, and the FAQ, home and download pages carry schema.org data. Canonical links, `og:url`, `og:image`, breadcrumbs, `sitemap.xml` and the sitemap line in `robots.txt` need absolute URLs, so they are built only when the site's address is known:

```bash
SITE_URL=https://keylatch.example bun run build
SITE_URL=https://keylatch.example bun run check:origins
```

Set `SITE_URL` for both commands (the origin check allows that origin only when it sees the same value). Without it the build still works and leaves those tags out.

The deploy target and domain are the maintainers' call and are not configured here.
