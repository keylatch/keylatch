import { existsSync } from 'node:fs';
import { defineConfig } from 'astro/config';

// The demo video is optional: the page shows it when the file is present at
// build time and falls back to the poster and a quickstart link otherwise.
const hasDemoVideo = existsSync(new URL('./public/video/demo.mp4', import.meta.url));

export default defineConfig({
  output: 'static',
  trailingSlash: 'ignore',
  build: {
    inlineStylesheets: 'always',
  },
  markdown: {
    // Code blocks follow the color scheme; highlighting is done at build time.
    shikiConfig: {
      themes: { light: 'github-light', dark: 'github-dark' },
    },
  },
  devToolbar: {
    enabled: false,
  },
  vite: {
    define: {
      __HAS_DEMO_VIDEO__: JSON.stringify(hasDemoVideo),
    },
  },
});
