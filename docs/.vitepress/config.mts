import { defineConfig } from 'vitepress'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const repo = 'https://github.com/fabriziosalmi/caddy-waf'
const site = 'https://www.caddy-waf.com/'

// Read the version straight out of the source rather than hard-coding it here,
// so the number shown in the nav cannot drift from the module it documents.
// Failing loudly is deliberate: a silent fallback would ship wrong docs.
const wafVersion = (() => {
  const src = readFileSync(
    fileURLToPath(new URL('../../caddywaf.go', import.meta.url)),
    'utf8',
  )
  const m = src.match(/wafVersionDefault\s*=\s*"(v[^"]+)"/)
  if (!m) throw new Error('could not read wafVersionDefault from caddywaf.go')
  return m[1]
})()

export default defineConfig({
  title: 'caddy-waf',
  description:
    'Open-source web application firewall for Caddy: regex rules with anomaly scoring, IP, country and ASN blocking, rate limiting and a built-in dashboard.',
  lang: 'en-US',

  // Served from the custom domain https://www.caddy-waf.com/ (CNAME in docs/public),
  // so the site lives at the root: base must be '/', not the old project subpath.
  base: '/',

  // Fail the build on a link to a page that does not exist, so the docs cannot
  // drift from the file tree unnoticed.
  ignoreDeadLinks: false,

  cleanUrls: true,
  lastUpdated: true,

  sitemap: { hostname: site },

  // Emit a per-page rel=canonical. VitePress ships none, and without it the
  // custom domain, the github.io origin and any tracking-parameter variants
  // read as separate URLs. relativePath is the page's source file; index.md
  // maps to the site root, every other page to its cleanUrl path.
  transformPageData(pageData) {
    const path = pageData.relativePath === 'index.md'
      ? ''
      : pageData.relativePath.replace(/\.md$/, '')
    const url = `${site}${path}`
    // Per-page title and description for link previews. These used to be
    // site-wide constants, so every shared page claimed to be the home page
    // (og:url) and carried the same title and summary.
    const fm = pageData.frontmatter
    const title = fm.titleTemplate === false || !pageData.title
      ? (pageData.title || 'caddy-waf')
      : `${pageData.title} | caddy-waf`
    const description = pageData.description || fm.description || ''
    fm.head ??= []
    fm.head.push(
      ['link', { rel: 'canonical', href: url }],
      ['meta', { property: 'og:url', content: url }],
      ['meta', { property: 'og:title', content: title }],
      ['meta', { property: 'og:description', content: description }],
    )
  },

  markdown: {
    // Shiki ships no Caddyfile grammar. nginx is the closest fit -- directive,
    // arguments, braces, '#' comments -- and the docs carry 13 Caddyfile
    // blocks, so falling back to plain text would cost real legibility.
    languageAlias: {
      caddyfile: 'nginx',
      cron: 'bash',
    },
    // Note: the single ```promql block in prometheus.md falls back to plain
    // text with a build warning. Shiki bundles no PromQL grammar and nothing
    // else is close enough to be worth aliasing.
  },

  head: [
    ['meta', { name: 'referrer', content: 'strict-origin-when-cross-origin' }],
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/logo.svg' }],
    ['link', { rel: 'icon', type: 'image/png', sizes: '32x32', href: '/favicon-32.png' }],
    ['link', { rel: 'apple-touch-icon', href: '/apple-touch-icon.png' }],
    ['meta', { name: 'theme-color', content: '#0369a1' }],
    // Cookieless page-view counts from the publisher's own Umami instance,
    // described in /privacy. /s.js is the instance's public tracker path (its
    // default /script.js is closed on purpose). data-domains keeps the
    // github.io origin, previews and local dev out of the numbers. No SRI hash:
    // the script's bytes change with every Umami upgrade.
    [
      'script',
      {
        defer: '',
        src: 'https://umami.edge99.net/s.js',
        'data-website-id': '509ccb78-e6a2-48ae-a6c9-0a6eee39c03e',
        'data-domains': 'www.caddy-waf.com',
      },
    ],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'caddy-waf' }],
    // Absolute URL: relative og:image values are not resolved by most crawlers.
    // PNG rather than SVG, which several of them refuse to render.
    ['meta', { property: 'og:image', content: `${site}og.png` }],
    ['meta', { property: 'og:image:width', content: '1200' }],
    ['meta', { property: 'og:image:height', content: '630' }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
    ['meta', { name: 'twitter:image', content: `${site}og.png` }],
    // Let Google Discover show large image previews rather than a thumbnail.
    // GitHub Pages cannot send an X-Robots-Tag header, so this lives in <head>.
    [
      'meta',
      {
        name: 'robots',
        content: 'index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1',
      },
    ],
    // Structured data so search engines and AI crawlers can identify the
    // project as a piece of software rather than inferring it from prose.
    [
      'script',
      { type: 'application/ld+json' },
      JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'SoftwareApplication',
        name: 'caddy-waf',
        description:
          'Open-source web application firewall for Caddy: regex rules with anomaly scoring, IP, country and ASN blocking, rate limiting and a built-in dashboard.',
        url: site,
        applicationCategory: 'SecurityApplication',
        operatingSystem: 'Linux, macOS, Windows',
        softwareVersion: wafVersion,
        license: 'https://www.gnu.org/licenses/agpl-3.0.html',
        author: { '@type': 'Person', name: 'Fabrizio Salmi' },
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      }),
    ],
  ],

  themeConfig: {
    // Object form so the nav-bar logo carries a real alt text; the bare string
    // form renders alt="" and reads as an unlabelled image to crawlers.
    logo: { src: '/logo.svg', alt: 'caddy-waf logo' },

    // Client-side index. No external search service is contacted, which keeps
    // the published site free of third-party requests.
    search: { provider: 'local' },

    nav: [
      { text: 'Introduction', link: '/introduction' },
      { text: 'Installation', link: '/installation' },
      { text: 'Configuration', link: '/configuration' },
      {
        // Tells the reader which build these pages describe -- the install
        // instructions and the security notes are both version-sensitive.
        text: wafVersion,
        items: [
          { text: 'Release notes', link: `${repo}/releases/tag/${wafVersion}` },
          { text: 'Changelog', link: `${repo}/blob/main/CHANGELOG.md` },
          { text: 'All releases', link: `${repo}/releases` },
          {
            text: 'Caddy module page',
            link: 'https://caddyserver.com/docs/modules/http.handlers.waf',
          },
          { text: 'Security advisories', link: `${repo}/security/advisories` },
        ],
      },
    ],

    sidebar: [
      {
        text: 'Getting started',
        collapsed: false,
        items: [
          { text: 'Introduction', link: '/introduction' },
          { text: 'Installation', link: '/installation' },
          { text: 'Build Caddy with plugins', link: '/build-caddy' },
          { text: 'caddy add-package', link: '/add-package-guide' },
          { text: 'Docker', link: '/docker' },
        ],
      },
      {
        text: 'Configuration',
        collapsed: false,
        items: [
          { text: 'Directives and JSON fields', link: '/configuration' },
          { text: 'Rules', link: '/rules' },
          { text: 'Blacklists', link: '/blacklists' },
          { text: 'Rate limiting', link: '/ratelimit' },
          { text: 'Country and ASN blocking', link: '/geoblocking' },
          { text: 'Client IP & trusted proxies', link: '/client-ip' },
          { text: 'Dynamic updates', link: '/dynamicupdates' },
        ],
      },
      {
        text: 'Observability',
        collapsed: false,
        items: [
          { text: 'Dashboard', link: '/dashboard' },
          { text: 'Live demo', link: '/demo' },
          { text: 'Metrics', link: '/metrics' },
          { text: 'Prometheus and Grafana', link: '/prometheus' },
          { text: 'ELK', link: '/caddy-waf-elk' },
        ],
      },
      {
        text: 'Reference',
        collapsed: false,
        items: [
          { text: 'Attack coverage', link: '/attacks' },
          { text: 'Security posture', link: '/security' },
          { text: 'Testing', link: '/testing' },
          { text: 'Traffic generator', link: '/caddytest' },
          { text: 'Helper scripts', link: '/scripts' },
        ],
      },
    ],

    socialLinks: [{ icon: 'github', link: repo }],

    editLink: {
      pattern: `${repo}/edit/main/docs/:path`,
      text: 'Edit this page on GitHub',
    },

    outline: { level: [2, 3] },

    footer: {
      // This site has its own privacy notice (/privacy) because, unlike the
      // other project sites covered by fabriziosalmi.github.io/privacy, it
      // runs page-view analytics.
      message: `Released under the AGPL-3.0 licence. <a href="${repo}/security/advisories">Security advisories</a>. <a href="/privacy">Privacy &amp; legal</a>.`,
      copyright: `Copyright © ${new Date().getFullYear()} Fabrizio Salmi`,
    },
  },
})
