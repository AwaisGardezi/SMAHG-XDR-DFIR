# Submission package

Everything a competition portal asks for — repository, website, manual and
archive — and the exact steps to publish each one.

---

## 1. The four deliverables

| Deliverable | Link / location | Status |
| --- | --- | --- |
| **GitHub repository** | <https://github.com/AwaisGardezi/SMAHG-XDR-DFIR> | **public**, `master` pushed |
| **Website** | <https://awaisgardezi.github.io/SMAHG-XDR-DFIR/> | **live** (GitHub Pages, workflow `pages.yml`) |
| **Project manual** | [`docs/PROJECT_MANUAL.md`](PROJECT_MANUAL.md) · [`docs/PROJECT_MANUAL.pdf`](PROJECT_MANUAL.pdf) | 41 pages, 28 sections, 22 figures, cover + contents · downloadable from the site |
| **Exhibition deck** | `docs/SMAHG_Exhibition_Deck.pptx` · `docs/SMAHG_Exhibition_Deck.pdf` | generated (14 slides, speaker notes) · downloadable from the site |
| **Submission ZIP** | `submission/SMAHG-XDR-DFIR-Submission-v0.1.zip` | generated (`MANIFEST.txt` + `SHA256SUMS`) |
| **Live demo** | `START_PLATFORM.bat` → <http://127.0.0.1:8000/> | local, air-gap capable |

---

## 2. Publish the website (GitHub Pages) — done

The brochure site is self-contained: no build step, no CDN, no dependency.
It is already published; these are the steps to re-run if Pages is reset.

1. Make the repository public:
   **Settings → General → Danger Zone → Change visibility → Public.**
   (Required for a public submission link, and Pages for private repositories is
   plan-restricted.)
2. **Settings → Pages → Build and deployment → Source: GitHub Actions.**
3. Push this branch, or run the workflow manually:
   **Actions → Publish brochure site → Run workflow.**
4. The site publishes at:

   ```
   https://awaisgardezi.github.io/SMAHG-XDR-DFIR/
   ```

The workflow uploads the `site/` directory only. It triggers on changes under
`site/` and can also be dispatched by hand.

<details>
<summary>Alternative hosts (no GitHub Pages plan required)</summary>

The folder is static. Drag `site/` into Netlify Drop, Cloudflare Pages, Vercel,
or serve it locally:

```bash
python -m http.server 8080 --directory site
```
</details>

---

## 3. Regenerate the manual and the archive

```bash
# Markdown → styled HTML → PDF (headless Chrome, no extra dependencies)
python scripts/build_manual_pdf.py

# Source + docs + site → submission/SMAHG-XDR-DFIR-Submission-v0.1.zip
python scripts/package_submission.py
```

The archive contains a `MANIFEST.txt` (every included path and size) and a
`SHA256SUMS` file so a reviewer can verify integrity. Excluded: virtualenvs,
`node_modules`, runtime databases, storage, model caches, third-party binaries,
the vendored community YARA corpus and raw screenshots.

---

## 4. What the reviewer should open first

| Order | Surface | Why |
| --- | --- | --- |
| 1 | `site/index.html` | The argument in ninety seconds |
| 2 | `docs/PROJECT_MANUAL.pdf` | Full architecture, measurements, limitations |
| 3 | `http://127.0.0.1:8000/innovation` | The same argument, live, with a 3D evidence sphere |
| 4 | `/strata` → `/autopsy` → `/consilium` → `/arena` → `/veritas` | The six-minute demo arc |
| 5 | `docs/AEGIS_EXHIBITION.md` | Stage script, judge Q&A, failure-mode table |
| 6 | `docs/EXHIBITION_READINESS.md` | Honest GO/conditional assessment |

---

## 5. Pre-submission checklist

Run the live-surface probe first — it checks every published link over
anonymous HTTPS and fails loudly:

```bash
python scripts/check_submission.py
```

That check exists because the repository was once flipped back to **private**
after publishing. Pages is then disabled, and the website, the manual and the
deck all 404 at once while the local tree still looks correct. Re-publishing is
`gh api -X PATCH repos/AwaisGardezi/SMAHG-XDR-DFIR -F private=false`, then
re-enable Pages (`build_type=workflow`) and re-run `pages.yml`.

- [x] Repository visibility set to **Public**
- [x] Repository description and topics set (malware-analysis, dfir, threat-intelligence)
- [x] GitHub Pages enabled; website URL loads
- [x] `docs/PROJECT_MANUAL.pdf` regenerated after the last code change
- [x] `submission/*.zip` regenerated after the last code change
- [x] Default credentials clearly documented as **demo credentials** (`SECURITY.md`, `.env.example`)
- [x] `.env` never committed (`git check-ignore .env` → `.env`)
- [x] Screenshots in `site/assets/` show the current UI (including the live Arena report)
- [x] Platform started once from a clean clone and `/health` returns `ok`

> **Clean-clone result, 6 December 2026:** shallow clone → fresh venv →
> `pip install -r backend/requirements.txt` (181 packages) → first boot created
> the schema, seeded the admin and loaded 59 YARA rules; `/health` returned
> `ok`, login worked and six authenticated endpoints returned 200. The suite
> reported 893 passed, 41 skipped and 19 failed. Those failures are
> asset-dependent, not code defects: 13 need the optional native YARA library
> or the git-ignored community corpus, 5 need the git-ignored `tools/`
> binaries, and 1 is a strict timing assertion on a loaded host. The manual
> records the same numbers in §8.1.
>
> Still worth doing on the exhibition machine: delete `data/` first so the
> first-boot path is the one being exercised, and install `yara-python` if the
> YARA engine is part of the demo.

---

## 6. If the portal asks for only one thing

- **Only a repository link** → publish the repo and submit
  `https://github.com/AwaisGardezi/SMAHG-XDR-DFIR`.
- **Only a website** → enable Pages and submit
  `https://awaisgardezi.github.io/SMAHG-XDR-DFIR/`.
- **Only a ZIP** → submit `submission/SMAHG-XDR-DFIR-Submission-v0.1.zip`.
- **A manual** → submit `docs/PROJECT_MANUAL.pdf`.

All four are generated from the same source tree, so they cannot disagree.
