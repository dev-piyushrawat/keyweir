/**
 * Drop-in example: calling OpenAI through Keyweir's local zero-leak proxy.
 * The script ONLY holds a scoped agent grant token (`kw_ag_...`).
 * The real OpenAI API key stays encrypted inside ~/.keyweir/vault.enc.json.
 *
 * Usage:
 *   KEYWEIR_GRANT=kw_ag_... node examples/openai-proxy-demo.mjs
 */

const proxyBase = process.env.KEYWEIR_PROXY_URL ?? "http://127.0.0.1:4747";
const grantToken = process.env.KEYWEIR_GRANT;

if (!grantToken) {
  console.error("Set KEYWEIR_GRANT to a scoped token from `keyweir grant create ...`");
  process.exit(1);
}

const response = await fetch(`${proxyBase}/v1/proxy/openai/v1/models`, {
  headers: {
    authorization: `Bearer ${grantToken}`,
  },
});

console.log("Status:", response.status);
console.log("Proxied by Keyweir:", response.headers.get("x-keyweir-proxied"));
console.log(await response.text());
