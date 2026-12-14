# APKMASTER

A responsive, static Android app discovery website.

## Files
- `index.html` — homepage, search, categories and app detail modal.
- `apps.json` — app catalogue. Add only apps you own or are authorised to distribute.
- `privacy.html`, `terms.html`, `contact.html` — starter policy and information pages.

## Add an app
1. Upload an APK you own or have permission to distribute to a GitHub Release (or another stable download host).
2. Copy the direct asset download URL.
3. Add an object to the `apps` array in `apps.json`, using a unique `id`.
4. Fill in accurate name, developer, category, version, size, description, permissions note and download URL.
5. Commit the updated JSON. The homepage reads the catalogue automatically.

Do not upload copyrighted APKs without permission. Scan releases, verify signatures and test installations before listing them. Do not describe an app as security-verified unless a real review has been completed.

## Deploy on Cloudflare Pages (free tier)
1. Sign in to Cloudflare and open Workers & Pages.
2. Create a Pages project and connect this GitHub repository.
3. For a plain static site, leave the build command blank and set the output directory to `/` (repository root) if the dashboard accepts it; otherwise follow the current Cloudflare Pages Git integration instructions.
4. Deploy. Every commit to the selected production branch triggers a new deployment.

No build framework is required.

## Before monetization
- Replace the placeholder contact details and review all policy text for accuracy.
- Publish useful original app reviews, guides and editorial content.
- Configure an appropriate consent experience for visitors where required.
- Apply to AdSense only when the site is complete and meets current programme policies. Approval is not guaranteed.
- AdMob is configured separately inside each Android app and requires compliance with current AdMob policies and app readiness requirements.
- Never click your own ads, encourage ad clicks, or place ads where they can be mistaken for download buttons.

## Important limitations
This is a static frontend. It does not yet have a secure user login, persistent upload dashboard, malware scanning service, download analytics backend or ad tags. The catalogue is maintained through GitHub commits until a secure backend is deliberately added. Do not put passwords, API keys or private signing keys in this repository.
