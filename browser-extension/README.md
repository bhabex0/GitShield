# GitShield Browser Extension

Manifest V3 extension that scans the current GitHub `/blob/` file through a self-hosted `POST /api/push-protection/scan` endpoint. Configure the dashboard root URL and an analyst bearer token in **Settings**. There is no hosted service URL or default token.

## Configure

1. Load the extension using one of the browser-specific instructions below.
2. Open its **Settings**/**Options** page.
3. Enter the dashboard URL, for example `http://127.0.0.1:8080` or `https://dashboard.internal.example`, and an analyst token.
4. Open a GitHub file and use **Scan current GitHub file** in the popup or the **GitShield scan** button on the page.

The extension requests HTTP(S) host permissions because the API location is configurable. Requests are made by the background extension context, avoiding GitHub page CORS restrictions. The token and last redacted scan result are stored in `storage.local`; tokens are not written to logs. Use a dedicated least-privilege token and HTTPS outside localhost.

The scanner first tries the public raw GitHub file, then falls back to lines rendered in the page (useful for accessible private files). API content is limited to 200,000 characters to match the backend. Large/virtualized files, branch names containing slashes when no raw link is available, and GitHub markup changes can limit content extraction; verify important scans with another client.

## Chrome and Edge (Chromium)

The root `manifest.json` uses a Manifest V3 service worker and can be loaded directly:

- Chrome: open `chrome://extensions`, enable **Developer mode**, choose **Load unpacked**, and select this directory.
- Edge: open `edge://extensions`, enable **Developer mode**, choose **Load unpacked**, and select this directory.

Alternatively run `npm run build:chrome` and load `dist/chrome`. Edge uses the same Chromium package; no separate Edge manifest is required.

## Firefox

Firefox's Manifest V3 background implementation differs from Chromium. Generate a package that uses a background event page instead of a service worker:

```sh
npm run build:firefox
```

Open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on**, and select `dist/firefox/manifest.json`. The generated manifest targets Firefox 115+ and includes a Gecko extension ID. Temporary add-ons are removed when Firefox restarts; persistent installation requires signing/distribution through Mozilla. Firefox Android and automatic updates are not configured.

## Local checks

Node.js is the only tooling requirement; there are no npm dependencies.

```sh
npm run check       # JavaScript syntax, manifest/HTML resources, PNG signatures and dimensions
npm test            # mocked local API payload/error/storage tests (no dashboard needed)
npm run build       # validated Chrome and Firefox packages in dist/
```

These checks do not replace loading the extension in each target browser or testing against a live dashboard.
