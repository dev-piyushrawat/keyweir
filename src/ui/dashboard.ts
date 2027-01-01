import { DASHBOARD_CSS } from "./dashboard-styles.js";
import { DASHBOARD_MARKUP } from "./dashboard-markup.js";
import { DASHBOARD_SCRIPT } from "./dashboard-script.js";

/**
 * Returns the self-contained, zero-CDN HTML/CSS/JS dashboard for Keyweir.
 * Uses strictly nonce-protected `<style>` and `<script>` tags with zero inline
 * event handlers (`on*`) and zero inline `style` attributes so CSP requires
 * no `'unsafe-inline'` directive (L-2).
 */
export function renderDashboardHtml(nonce = ""): string {
  const safeNonce = nonce.replace(/[^A-Za-z0-9+/=_-]/g, "");
  const nonceAttr = safeNonce ? ` nonce="${safeNonce}"` : "";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Keyweir — Local AI Key Vault &amp; Scoped Proxy</title>
<style${nonceAttr}>${DASHBOARD_CSS}</style>
</head>
<body>
${DASHBOARD_MARKUP}<script${nonceAttr}>${DASHBOARD_SCRIPT}</script>
</body>
</html>`;
}
