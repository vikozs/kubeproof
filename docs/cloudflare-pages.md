# Cloudflare Pages deployment

KubeProof's website is a static Vite build and does not require Workers, environment variables, or paid Cloudflare features.

## Dashboard settings

Create a Pages project connected to the GitHub repository with:

| Setting | Value |
| --- | --- |
| Production branch | `main` |
| Root directory | `web` |
| Framework preset | `Vite` |
| Build command | `npm run build` |
| Build output directory | `dist` |
| Node version | `22` |

No build secrets are required.

## Custom domain

In **Workers & Pages > kubeproof > Custom domains**, add `kubeproof.kosir.info`.

If `kosir.info` is already a Cloudflare-managed zone, accept the offered DNS record. Otherwise create this DNS record at the authoritative DNS provider:

| Type | Name | Target | Proxy |
| --- | --- | --- | --- |
| CNAME | `kubeproof` | `<your-pages-project>.pages.dev` | Proxied when managed by Cloudflare |

Replace the target with the actual `pages.dev` hostname shown in the Pages dashboard. Wait for Cloudflare to issue the edge certificate, then verify `https://kubeproof.kosir.info`.

The repository includes `web/public/_headers` and `web/public/_redirects`; Vite copies them into `dist`.
