import { existsSync, writeFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';
import { SITE_URL } from './links.mjs';

// The demo video is optional: the page shows it when the file is present at
// build time and falls back to the poster and an install link otherwise.
const hasDemoVideo = existsSync(new URL('./public/video/demo.mp4', import.meta.url));

// Writes sitemap.xml after the build. A sitemap needs absolute URLs, so it is
// written only when SITE_URL is set. The 404 page is left out.
const sitemap = {
  name: 'sitemap',
  hooks: {
    'astro:build:done': ({ dir, pages }) => {
      if (!SITE_URL) return;
      const urls = pages
        .map((p) => p.pathname.replace(/\/$/, ''))
        .filter((p) => p !== '404')
        .sort()
        .map((p) => `  <url><loc>${SITE_URL}/${p}</loc></url>`);
      const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join('\n')}\n</urlset>\n`;
      writeFileSync(new URL('sitemap.xml', dir), xml);
    },
  },
};

export default defineConfig({
  site: SITE_URL || undefined,
  output: 'static',
  // Pages build to how-it-works.html and are linked without a trailing slash,
  // so every page has one address.
  trailingSlash: 'never',
  build: {
    format: 'file',
    inlineStylesheets: 'always',
  },
  devToolbar: {
    enabled: false,
  },
  integrations: [sitemap],
  vite: {
    define: {
      __HAS_DEMO_VIDEO__: JSON.stringify(hasDemoVideo),
    },
  },
});
