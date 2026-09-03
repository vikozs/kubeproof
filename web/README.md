# KubeProof website

Static React and TypeScript site built with Vite.

## Local development

```sh
npm install
npm run dev
```

Validation:

```sh
npm test
npm run typecheck
npm run build
```

## Cloudflare Pages

Create a Pages project from the KubeProof Git repository and use:

- Framework preset: `Vite`
- Production branch: `main`
- Root directory: `web`
- Build command: `npm run build`
- Build output directory: `dist`
- Node.js version: `22`

No environment variables are required. Do not set a SPA fallback in the dashboard because `public/_redirects` is included in the build.

## Custom domain

1. Open the Pages project in Cloudflare.
2. Select **Custom domains**, then **Set up a custom domain**.
3. Enter `kubeproof.kosir.info`.
4. If `kosir.info` uses Cloudflare DNS, accept the proposed CNAME record. Cloudflare creates the record and provisions TLS.
5. If DNS is hosted elsewhere, create the exact CNAME target shown by Pages for `kubeproof.kosir.info`.
6. Wait until the Pages custom-domain status is active, then verify HTTPS, the canonical URL, `robots.txt`, and `sitemap.xml`.

Keep the generated `*.pages.dev` hostname available for diagnostics. The site metadata uses `https://kubeproof.kosir.info/` as the canonical origin.
