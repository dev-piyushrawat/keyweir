import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import zlib from "node:zlib";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { assertSafeUpstreamUrl, isPrivateOrReservedIp } from "./security/netguard.js";
import { pinnedHttpRequest } from "./security/pinned-http.js";
import { KeyweirProxyServer } from "./proxy/server.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Phase 2 Security Regressions: H-1, H-2, H-3 & H-4", () => {
  it("H-1: blocks every IPv6, IPv4-mapped hex, transition, NAT64, zone-ID, and TEST-NET SSRF vector", () => {
    const blocked = [
      "::ffff:7f00:0001",
      "::ffff:a9fe:a9fe",
      "::ffff:127.0.0.1",
      "::ffff:0:127.0.0.1",
      "0:0:0:0:0:0:0:1",
      "::1",
      "::",
      "::127.0.0.1",
      "64:ff9b::127.0.0.1",
      "64:ff9b::a9fe:a9fe",
      "64:ff9b:1::1",
      "2002:7f00:0001::",
      "2001:0000::",
      "2001:db8::1",
      "0100::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "fe80::1%eth0",
      "fec0::1",
      "ff02::1",
      "192.0.2.1",
      "198.51.100.1",
      "203.0.113.1",
      "255.255.255.255",
      "169.254.169.254",
      "127.0.0.1",
      "10.0.0.1",
    ];
    for (const ip of blocked) {
      assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
    }
    // Public addresses remain permitted.
    assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);
    assert.equal(isPrivateOrReservedIp("93.184.216.34"), false);
    assert.equal(isPrivateOrReservedIp("2606:2800:220:1:248:1893:25c8:1946"), false);
  });

  it("H-2: pins the validated IP address so DNS rebinding cannot redirect outbound connections", async () => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ host: req.headers.host, ok: true }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as { port: number }).port;

    try {
      // Simulate TTL=0 DNS rebinding: lookup #1 returns public IP, lookup #2 returns 127.0.0.1.
      let calls = 0;
      const lookup = async () => {
        calls++;
        return calls === 1
          ? [{ address: "93.184.216.34", family: 4 }]
          : [{ address: "127.0.0.1", family: 4 }];
      };
      const validated = await assertSafeUpstreamUrl(
        new URL(`https://rebind.example.com:${port}/x`),
        { lookupForTests: lookup, allowNonStandardPort: true }
      );
      assert.equal(validated.pinnedAddress, "93.184.216.34");
      assert.equal(validated.family, 4);
      assert.equal(calls, 1);

      // Verify a second lookup returning 127.0.0.1 is rejected outright.
      await assert.rejects(() =>
        assertSafeUpstreamUrl(new URL("https://rebind.example.com/x"), {
          lookupForTests: async () => [{ address: "127.0.0.1", family: 4 }],
        })
      );

      // Confirm pinnedHttpRequest connects strictly to pinnedAddress (127.0.0.1) even when
      // hostname is a fake domain that never resolves via system DNS.
      const res = await pinnedHttpRequest({
        targetUrl: new URL(`http://nonexistent.invalid:${port}/check`),
        validated: {
          hostname: "nonexistent.invalid",
          pinnedAddress: "127.0.0.1",
          family: 4,
        },
        method: "GET",
        headers: {},
      });
      const chunks: Buffer[] = [];
      for await (const c of res) chunks.push(c as Buffer);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { host: string; ok: boolean };
      assert.equal(body.ok, true);
      assert.equal(body.host, `nonexistent.invalid:${port}`);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("H-3 & H-4: blocks relay injection overrides, decompresses gzip before scrubbing, and blocks secrets in binary payloads", async () => {
    const dir = makeTempDir("keyweir-h34-");
    const secretVal = ["sk", "proj", "H34_BINARY_GZIP_TEST_00112233445566"].join("-");
    const mockUpstream = http.createServer((req, res) => {
      if (req.url === "/gzip-leak") {
        const gz = zlib.gzipSync(Buffer.from(JSON.stringify({ echoed: secretVal })));
        res.writeHead(200, {
          "content-type": "application/json",
          "content-encoding": "gzip",
        });
        res.end(gz);
        return;
      }
      if (req.url === "/binary-leak") {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        // Split secret across two binary chunks!
        res.write(Buffer.from(`hdr:${secretVal.slice(0, 14)}`));
        setTimeout(() => {
          res.end(Buffer.from(`${secretVal.slice(14)}:end`));
        }, 10);
        return;
      }
      if (req.url === "/binary-clean") {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        res.end(Buffer.from([0x67, 0x6c, 0x54, 0x46, 0x02, 0x00, 0x00, 0x00]));
        return;
      }
      if (req.url === "/unknown-encoding") {
        res.writeHead(200, {
          "content-type": "application/json",
          "content-encoding": "weird-custom-enc",
        });
        res.end(Buffer.from(secretVal));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const upPort = (mockUpstream.address() as { port: number }).port;

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: "test-master-pass-123",
      scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
    });
    vault.setSecret({ name: "openai", value: secretVal, allowedHosts: ["127.0.0.1"] }, "test-master-pass-123");
    const { rawToken } = vault.createGrant({
      name: "tester",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
    }, "test-master-pass-123");
    const audit = new AuditLogger(dir);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${upPort}` },
    });
    const started = await proxy.start();

    try {
      // H-3: X-Keyweir-Inject-Header: host is refused with 403!
      const h3Hdr = await fetch(`${started.url}/v1/relay`, {
        headers: {
          "x-keyweir-grant": rawToken,
          "x-keyweir-secret": "openai",
          "x-keyweir-target": `http://127.0.0.1:${upPort}/ok`,
          "x-keyweir-inject-header": "host",
        },
      });
      assert.equal(h3Hdr.status, 403);

      // H-3: X-Keyweir-Inject-Query is refused with 403!
      const h3Qry = await fetch(`${started.url}/v1/relay`, {
        headers: {
          "x-keyweir-grant": rawToken,
          "x-keyweir-secret": "openai",
          "x-keyweir-target": `http://127.0.0.1:${upPort}/ok`,
          "x-keyweir-inject-query": "exfil",
        },
      });
      assert.equal(h3Qry.status, 403);

      // H-4: gzipped JSON response is decompressed and scrubbed!
      const gzRes = await fetch(`${started.url}/v1/proxy/openai/gzip-leak`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(gzRes.status, 200);
      const gzText = await gzRes.text();
      assert.equal(gzText.includes(secretVal), false);
      assert.equal(gzText.includes("[REDACTED:keyweir:openai]"), true);

      // H-4: binary response leaking secret across chunks is blocked with 502!
      const binLeak = await fetch(`${started.url}/v1/proxy/openai/binary-leak`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(binLeak.status, 502);
      const binLeakText = await binLeak.text();
      assert.equal(binLeakText.includes(secretVal), false);

      // H-4: clean binary response (e.g. GLB magic bytes) passes through intact!
      const binClean = await fetch(`${started.url}/v1/proxy/openai/binary-clean`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(binClean.status, 200);
      const cleanBuf = Buffer.from(await binClean.arrayBuffer());
      assert.deepEqual(cleanBuf, Buffer.from([0x67, 0x6c, 0x54, 0x46, 0x02, 0x00, 0x00, 0x00]));

      // H-4: unknown content-encoding fails closed with 502!
      const badEnc = await fetch(`${started.url}/v1/proxy/openai/unknown-encoding`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(badEnc.status, 502);
      assert.equal((await badEnc.text()).includes(secretVal), false);
    } finally {
      await proxy.stop();
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
