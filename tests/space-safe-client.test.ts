import { beforeEach, describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { P256Keypair, Secp256k1Keypair, formatMultikey } from "@atproto/crypto";
import type { Env } from "../src/env";
import {
  invalidateDidCache,
  resetDidCacheForTests,
  resolveAtprotoKemKey,
  resolveAtprotoSigningKey,
  resolveDidDocument,
  resolveDidServiceEndpoint,
  resolveVerifiedHandle,
} from "../src/lib/space/did-resolution";
import { isBlockedIpAddress } from "../src/lib/space/ip-address";
import {
  isSafeExternalUrl,
  isSafeXrpcBaseUrl,
  resetSafeClientCachesForTests,
  resolveDnsTxtRecords,
  resolvePublicDnsAddresses,
  safeFetchBytes,
  safeFetchJson,
} from "../src/lib/space/safe-client";

const TEST_ENV = {
  PDS_HOSTNAME: "pds.myhost.com",
  PDS_HANDLE: "alice.myhost.com",
} as unknown as Env;

function jsonResponse(body: unknown, status = 200, contentType = "application/json"): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": contentType },
  });
}

function makeDohFetch(
  handler: (url: URL, init?: RequestInit) => Response | Promise<Response>,
): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl = input instanceof Request ? input.url : String(input);
    return handler(new URL(rawUrl), init);
  }) as typeof fetch;
}

describe("IPv4 and IPv6 CIDR blocking", () => {
  it("blocks all non-global-unicast IPv4 ranges and allows public IPv4", () => {
    const blockedIpv4 = [
      "0.0.0.0",
      "0.1.2.3",
      "10.0.0.1",
      "100.64.0.1",
      "100.127.255.254",
      "127.0.0.1",
      "127.255.255.254",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.254",
      "192.0.0.1",
      "192.0.2.1",
      "192.88.99.1",
      "192.168.0.1",
      "198.18.0.1",
      "198.19.255.254",
      "198.51.100.1",
      "203.0.113.1",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
      "0127.0.0.1",
    ];
    for (const address of blockedIpv4) {
      expect(isBlockedIpAddress(address)).toBe(true);
    }

    const publicIpv4 = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "100.128.0.1"];
    for (const address of publicIpv4) {
      expect(isBlockedIpAddress(address)).toBe(false);
    }
  });

  it("blocks all non-global-unicast IPv6 ranges including transition prefixes and allows global unicast", () => {
    const blockedIpv6 = [
      "::",
      "::1",
      "0::1",
      "0:0:0:0:0:0:0:1",
      "::ffff:7f00:1",
      "::ffff:127.0.0.1",
      "::ffff:93.184.216.34",
      "::127.0.0.1",
      "64:ff9b::1",
      "64:ff9b::93.184.216.34",
      "64:ff9b:1::1",
      "2002:7f00:1::",
      "2001::1",
      "2001:db8::1",
      "100::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "fe80::1%eth0",
      "fec0::1",
      "ff02::1",
      "3fff::1",
    ];
    for (const address of blockedIpv6) {
      expect(isBlockedIpAddress(address)).toBe(true);
    }

    const publicIpv6 = [
      "2606:4700:4700::1111",
      "2001:4860:4860::8888",
      "[2606:2800:220:1:248:1893:25c8:1946]",
    ];
    for (const address of publicIpv6) {
      expect(isBlockedIpAddress(address)).toBe(false);
    }
  });
});

describe("URL, hostname, self-SSRF, and XRPC base URL checks", () => {
  it("blocks trailing-dot reserved hostnames, single-label hosts, reserved TLDs, IP literals, and self-SSRF", () => {
    const unsafeUrls = [
      "http://public.example.com/resource",
      "https://localhost/resource",
      "https://localhost./resource",
      "https://sub.localhost./resource",
      "https://printer.local/resource",
      "https://metadata.internal/resource",
      "https://1.0.0.127.in-addr.arpa/resource",
      "https://hidden.onion/resource",
      "https://service.alt/resource",
      "https://demo.example/resource",
      "https://broken.invalid/resource",
      "https://singlelabel/resource",
      "https://127.0.0.1/resource",
      "https://[2606:4700:4700::1111]/resource",
      "https://public.example.com:8443/resource",
      "https://user:pass@public.example.com/resource",
      "https://public.example.com/resource#frag",
      "https://pds.myhost.com/xrpc/test",
      "https://pds.myhost.com./xrpc/test",
      "https://alice.myhost.com/xrpc/test",
    ];
    for (const url of unsafeUrls) {
      expect(isSafeExternalUrl(url, TEST_ENV)).toBe(false);
    }

    expect(isSafeExternalUrl("https://remote.example.com/path", TEST_ENV)).toBe(true);
    expect(
      isSafeExternalUrl("https://pds.myhost.com/xrpc/test", TEST_ENV, {
        allowSelfOrigin: true,
      }),
    ).toBe(true);
  });

  it("enforces empty path, query, hash, and userinfo on isSafeXrpcBaseUrl", () => {
    expect(isSafeXrpcBaseUrl("https://remote.example.com", TEST_ENV)).toBe(true);
    expect(isSafeXrpcBaseUrl("https://remote.example.com/", TEST_ENV)).toBe(true);
    expect(isSafeXrpcBaseUrl("https://remote.example.com/xrpc", TEST_ENV)).toBe(false);
    expect(isSafeXrpcBaseUrl("https://remote.example.com/?a=1", TEST_ENV)).toBe(false);
    expect(isSafeXrpcBaseUrl("https://remote.example.com?", TEST_ENV)).toBe(false);
    expect(isSafeXrpcBaseUrl("https://remote.example.com#x", TEST_ENV)).toBe(false);
    expect(isSafeXrpcBaseUrl("https://u@remote.example.com", TEST_ENV)).toBe(false);
    expect(isSafeXrpcBaseUrl("https://pds.myhost.com", TEST_ENV)).toBe(false);
  });
});

describe("DoH fail-closed validation, DNS caching, redirects, and size limits", () => {
  beforeEach(() => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
  });

  it("fails closed on non-200 DoH, TC: true, error Status, and mixed public+private IPs", async () => {
    await expect(
      resolvePublicDnsAddresses(
        "badstatus.example.com",
        undefined,
        makeDohFetch(() => jsonResponse({}, 503)),
      ),
    ).rejects.toThrow(/HTTP 503/);

    await expect(
      resolvePublicDnsAddresses(
        "truncated.example.com",
        undefined,
        makeDohFetch(() => jsonResponse({ Status: 0, TC: true, Answer: [] })),
      ),
    ).rejects.toThrow(/truncated/);

    await expect(
      resolvePublicDnsAddresses(
        "servfail.example.com",
        undefined,
        makeDohFetch(() => jsonResponse({ Status: 2, TC: false })),
      ),
    ).rejects.toThrow(/error status 2/);

    await expect(
      resolvePublicDnsAddresses(
        "dualhomed.example.com",
        undefined,
        makeDohFetch((url) =>
          url.searchParams.get("type") === "A"
            ? jsonResponse({
                Status: 0,
                Answer: [
                  { type: 1, TTL: 120, data: "93.184.216.34" },
                  { type: 1, TTL: 120, data: "10.0.0.5" },
                ],
              })
            : jsonResponse({ Status: 0, Answer: [] }),
        ),
      ),
    ).rejects.toThrow(/blocked address/);
  });

  it("caches public DNS resolutions within TTL and decodes multi-segment TXT records", async () => {
    let dohCalls = 0;
    const mockFetch = makeDohFetch((url) => {
      dohCalls += 1;
      const type = url.searchParams.get("type");
      if (type === "A") {
        return jsonResponse({
          Status: 0,
          Answer: [{ type: 1, TTL: 120, data: "93.184.216.34" }],
        });
      }
      if (type === "AAAA") {
        return jsonResponse({ Status: 0, Answer: [] });
      }
      return jsonResponse({
        Status: 0,
        Answer: [{ type: 16, TTL: 60, data: '"did=did:plc:" "ewvi7nxzyoun6zhxrhs64oiz"' }],
      });
    });

    const first = await resolvePublicDnsAddresses("cached.example.com", undefined, mockFetch);
    const second = await resolvePublicDnsAddresses("cached.example.com", undefined, mockFetch);
    expect(first).toEqual(["93.184.216.34"]);
    expect(second).toEqual(["93.184.216.34"]);
    expect(dohCalls).toBe(2); // 1 A + 1 AAAA on first call, 0 on cached second call

    const txt = await resolveDnsTxtRecords("_lexicon.example.com", undefined, mockFetch);
    expect(txt).toEqual(["did=did:plc:ewvi7nxzyoun6zhxrhs64oiz"]);
  });

  it("rejects redirects, enforces maxResponseBytes, and cancels body on redirect", async () => {
    let bodyCancelled = false;
    const mockFetch = makeDohFetch((url) => {
      if (url.hostname === "cloudflare-dns.com") {
        return jsonResponse({
          Status: 0,
          Answer: url.searchParams.get("type") === "A"
            ? [{ type: 1, TTL: 120, data: "93.184.216.34" }]
            : [],
        });
      }
      if (url.pathname === "/redirect") {
        const stream = new ReadableStream<Uint8Array>({
          cancel() {
            bodyCancelled = true;
          },
        });
        return new Response(stream, {
          status: 302,
          headers: { location: "https://127.0.0.1/secret" },
        });
      }
      return new Response("a".repeat(2048), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    await expect(
      safeFetchBytes("https://remote.example.com/redirect", {
        fetchImplementation: mockFetch,
      }),
    ).rejects.toThrow(/redirected/);
    expect(bodyCancelled).toBe(true);

    await expect(
      safeFetchJson("https://remote.example.com/large", {
        maxResponseBytes: 512,
        fetchImplementation: mockFetch,
      }),
    ).rejects.toThrow(/too large/);
  });

  it("blocks async SecretsStoreSecret PDS_HANDLE self-SSRF", async () => {
    const secretHandleEnv = {
      PDS_HANDLE: { get: async () => "secret-self.example.com" },
    } as unknown as Env;

    await expect(
      safeFetchBytes("https://secret-self.example.com/xrpc/test", {
        environment: secretHandleEnv,
      }),
    ).rejects.toThrow(/targets local PDS host/);
  });
});

describe("DID document resolution, caching, and bidirectional handle verification", () => {
  beforeEach(() => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
  });

  it("resolves did:plc and single-host did:web, verifies controller, supports forceRefresh, and verifies handles", async () => {
    const signingKey1 = await Secp256k1Keypair.create();
    const signingKey2 = await Secp256k1Keypair.create();
    const kemKey = await P256Keypair.create();
    const plcDid = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
    const handle = "alice.example.com";

    let activeSigningKey = signingKey1;
    let docFetchCount = 0;

    const mockFetch = makeDohFetch((url) => {
      if (url.hostname === "cloudflare-dns.com") {
        const type = url.searchParams.get("type");
        const name = url.searchParams.get("name");
        if (type === "TXT" && name === `_atproto.${handle}`) {
          return jsonResponse({
            Status: 0,
            Answer: [{ type: 16, TTL: 60, data: `"did=${plcDid}"` }],
          });
        }
        return jsonResponse({
          Status: 0,
          Answer: type === "A" ? [{ type: 1, TTL: 120, data: "93.184.216.34" }] : [],
        });
      }

      if (url.href === `https://plc.directory/${plcDid}`) {
        docFetchCount += 1;
        return jsonResponse({
          id: plcDid,
          alsoKnownAs: [`at://${handle}`],
          verificationMethod: [
            {
              id: `${plcDid}#atproto`,
              type: "Multikey",
              controller: plcDid,
              publicKeyMultibase: formatMultikey(
                activeSigningKey.jwtAlg,
                activeSigningKey.publicKeyBytes(),
              ),
            },
            {
              id: `${plcDid}#atproto_kem`,
              type: "Multikey",
              controller: plcDid,
              publicKeyMultibase: formatMultikey(
                kemKey.jwtAlg,
                kemKey.publicKeyBytes(),
              ),
            },
            {
              // Wrong controller must be ignored.
              id: `${plcDid}#hijacked`,
              type: "Multikey",
              controller: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb",
              publicKeyMultibase: formatMultikey(
                kemKey.jwtAlg,
                kemKey.publicKeyBytes(),
              ),
            },
          ],
          service: [
            {
              id: "#atproto_pds",
              type: "AtprotoPersonalDataServer",
              serviceEndpoint: "https://remote-pds.example.com",
            },
          ],
        });
      }

      return new Response("not found", { status: 404 });
    });

    const document = await resolveDidDocument(plcDid, {
      fetchImplementation: mockFetch,
    });
    expect(document).not.toBeNull();
    expect(document?.verificationMethods.hijacked).toBeUndefined();
    expect(
      await resolveAtprotoSigningKey(plcDid, { fetchImplementation: mockFetch }),
    ).toBe(signingKey1.did());
    expect(
      await resolveAtprotoKemKey(plcDid, { fetchImplementation: mockFetch }),
    ).toBe(kemKey.did());
    expect(
      await resolveDidServiceEndpoint(`${plcDid}#atproto_pds`, {
        fetchImplementation: mockFetch,
      }),
    ).toBe("https://remote-pds.example.com");
    expect(docFetchCount).toBe(1);

    // Key rotation with forceRefresh updates cached key.
    activeSigningKey = signingKey2;
    expect(
      await resolveAtprotoSigningKey(plcDid, {
        forceRefresh: true,
        fetchImplementation: mockFetch,
      }),
    ).toBe(signingKey2.did());
    expect(docFetchCount).toBe(2);

    // Bidirectional handle verification succeeds via DNS TXT.
    expect(
      await resolveVerifiedHandle(plcDid, { fetchImplementation: mockFetch }),
    ).toBe(handle);

    // Invalid did:web with path segments must be rejected without fetching.
    invalidateDidCache(plcDid);
    expect(
      await resolveDidDocument("did:web:example.com:nested:path", {
        fetchImplementation: mockFetch,
      }),
    ).toBeNull();
  });

  it("blocks PDS_DID did:web self-SSRF, rejects disallowed handle TLDs without DoH lookup, and blocks unsafe proxy serviceEndpoints", async () => {
    const didWebSelfEnv = {
      PDS_DID: "did:web:self-did.example.com",
    } as unknown as Env;
    expect(
      isSafeExternalUrl("https://self-did.example.com/xrpc/test", didWebSelfEnv),
    ).toBe(false);

    const asyncDidWebSelfEnv = {
      PDS_DID: { get: async () => "did:web:async-self.example.com" },
    } as unknown as Env;
    await expect(
      safeFetchBytes("https://async-self.example.com/xrpc/test", {
        environment: asyncDidWebSelfEnv,
      }),
    ).rejects.toThrow(/targets local PDS host/);

    // Disallowed handle TLDs (.local, .localhost, .internal, .example, .invalid) must fail closed without TXT query.
    let txtQueries = 0;
    const disallowedPlcDid = "did:plc:cccccccccccccccccccccccc";
    const disallowedFetch = makeDohFetch((url) => {
      if (url.hostname === "cloudflare-dns.com") {
        if (url.searchParams.get("type") === "TXT") {
          txtQueries += 1;
        }
        return jsonResponse({
          Status: 0,
          Answer: url.searchParams.get("type") === "A"
            ? [{ type: 1, TTL: 120, data: "93.184.216.34" }]
            : [],
        });
      }
      return jsonResponse({
        id: disallowedPlcDid,
        alsoKnownAs: ["at://alice.local"],
      });
    });
    expect(
      await resolveVerifiedHandle(disallowedPlcDid, {
        fetchImplementation: disallowedFetch,
      }),
    ).toBeNull();
    expect(txtQueries).toBe(0);

    // Unsafe remote serviceEndpoint in appview/did-resolver.ts must be rejected.
    const { resolveProxyTargetWithRegistry, __testHooks } = await import(
      "../src/lib/appview/did-resolver"
    );
    __testHooks.reset();
    try {
      __testHooks.setFetcher(async (did) => ({
        id: did,
        service: [
          {
            id: "#atproto_appview",
            serviceEndpoint: "http://169.254.169.254/latest/meta-data",
          },
        ],
      }));
      await expect(
        resolveProxyTargetWithRegistry(
          TEST_ENV,
          "did:web:untrusted.example.com#atproto_appview",
          {} as never,
        ),
      ).rejects.toThrow(/not safe/);
    } finally {
      __testHooks.reset();
    }
  });
});
