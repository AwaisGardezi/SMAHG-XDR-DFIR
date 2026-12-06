# Brochure site

A single, dependency-free page that presents the project to a reviewer: the
five proofs, the differentiator matrix, the architecture, captured console
screenshots and the six-minute demo arc. Everything is inline (CSS, JavaScript,
software-3D globe), so it renders identically on GitHub Pages, a USB stick, or
an air-gapped laptop with no network.

| File | Purpose |
| --- | --- |
| `index.html` | The brochure page |
| `manual.html` | Rendered project manual (print to PDF from the browser) |
| `assets/*.png` | Captured console screenshots referenced by `index.html` |
| `assets/SMAHG-Project-Manual.pdf` | Downloadable manual (copy of `docs/PROJECT_MANUAL.pdf`) |
| `assets/SMAHG-Exhibition-Deck.pdf` | Downloadable 14-slide deck (copy of `docs/SMAHG_Exhibition_Deck.pdf`) |

The two PDFs are copies so the site stays self-contained and every download
link resolves on Pages from a `site/`-only deploy. Refresh them with
`scripts/sync_site_assets.py` after regenerating the manual or the deck.

## Publish with GitHub Pages

1. Push the repository to GitHub (default branch `master`).
2. **Settings → Pages → Build and deployment → Source: GitHub Actions.**
3. Run the **Publish brochure site** workflow, or push a change under `site/`.
4. The site appears at:

   `https://<user>.github.io/<repository>/`

   For this project: <https://awaisgardezi.github.io/SMAHG-XDR-DFIR/>

> GitHub Pages for a **private** repository requires a plan that includes Pages
> for private repos. Making the repository public (required for most competition
> submissions anyway) removes that restriction.

## Publish anywhere else

The folder is static — drag it into Netlify Drop, Cloudflare Pages, Vercel, or
serve it locally:

```bash
python -m http.server 8080 --directory site
```
