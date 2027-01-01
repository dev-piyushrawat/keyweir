# Contributing to Keyweir

Thank you for helping build practical local credential tooling for AI agents!

## Philosophy

1. **Zero runtime dependencies**: Keyweir stays lean and auditable using Node.js built-ins only (`node:crypto`, `node:http`, `node:test`, etc.).
2. **Fail closed**: Ambiguous configs, missing host allowlists, bad passphrases, or invalid signatures must deny access rather than silently fall back.
3. **Never leak secrets in tests or examples**: Use clearly synthetic, non-production strings in tests.

## Local Setup

```bash
npm install
npm run build
npm run typecheck
npm test
npm run scan:self
```

## Good First Contributions

- Additional provider specs in `src/vault/providers.ts`
- New game/3D/automation bridge templates in `src/bridge/manifest.ts` (Unity, Unreal, FFmpeg, ComfyUI, etc.)
- Leak scanner rules in `src/scanner/scanner.ts` (with false-positive tests!)
- Native macOS/Linux verification and hardening for existing OS keychain adapters (Windows DPAPI, macOS Keychain, Linux Secret Service)

## Pull Requests

- Keep PRs focused and include `node:test` coverage for behavior changes.
- Ensure `npm test` and `npm run scan:self` pass before submitting.
- Never commit `~/.keyweir`, vault files, `.env` files, or real credentials.
