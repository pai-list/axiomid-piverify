import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import worker, { canonicalizeValue, type EnvBindings } from "../index";
import { PiNetworkAgentBridge } from "../pi-sdk-bridge";
import { KYAPassportEngine } from "../kya-passport-engine";

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function createTestIssuerKeys() {
  const kp = (await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", kp.privateKey)) as ArrayBuffer);
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
  return {
    publicKey: kp.publicKey,
    privateKeyB64: bytesToBase64(pkcs8),
    publicKeyB64: bytesToBase64(spki),
  };
}

describe("axiomid-piverify Worker (P0 security hardened)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("handles health check endpoint", async () => {
    const req = new Request("https://piverify.axiomid.app/health");
    const res = await worker.fetch(req);
    expect(res.status).toBe(200);
    const json = (await res.json()) as { status: string; service: string };
    expect(json.status).toBe("healthy");
    expect(json.service).toBe("axiomid-piverify");
  });

  it("rejects unauthenticated requests on AI endpoints and passport issuance with 401", async () => {
    const env: EnvBindings = {
      AI: { run: vi.fn() },
    };

    for (const [path, body] of [
      ["/api/v1/chat", JSON.stringify({ message: "hi" })],
      ["/api/v1/voice/tts", JSON.stringify({ text: "hello" })],
      ["/api/v1/voice/stt", "fake-audio"],
      ["/api/v1/passport/issue", JSON.stringify({ username: "victim", piUid: "victim-uid" })],
    ] as const) {
      const res = await worker.fetch(
        new Request(`https://piverify.axiomid.app${path}`, {
          method: "POST",
          body,
        }),
        env,
      );
      expect(res.status).toBe(401);
    }
    expect(env.AI?.run).not.toHaveBeenCalled();
  });

  it("fails closed with 503 when ISSUER_PRIVATE_KEY is missing (no ephemeral keys)", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ uid: "pi-uid-710", username: "Pioneer710" }), { status: 200 }),
      ),
    );

    const req = new Request("https://piverify.axiomid.app/api/v1/passport/issue", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer valid-pi-token",
      },
      body: JSON.stringify({ attributes: { role: "builder" } }),
    });
    const res = await worker.fetch(req, {});
    expect(res.status).toBe(503);
  });

  it("rejects spoofing another user's piUid with 403 Forbidden", async () => {
    const keys = await createTestIssuerKeys();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ uid: "attacker-uid", username: "Attacker" }), { status: 200 }),
      ),
    );

    const store = new Map<string, string>();
    const env: EnvBindings = {
      ISSUER_PRIVATE_KEY: keys.privateKeyB64,
      PASSPORTS: {
        get: async (k) => store.get(k) ?? null,
        put: async (k, v) => {
          store.set(k, v);
        },
      },
    };

    const req = new Request("https://piverify.axiomid.app/api/v1/passport/issue", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer attacker-token",
      },
      body: JSON.stringify({ piUid: "victim-uid" }),
    });
    const res = await worker.fetch(req, env);
    expect(res.status).toBe(403);
    expect(store.size).toBe(0);
  });

  it("issues an Ed25519 passport signed by persistent issuer key and resolves its DID", async () => {
    const keys = await createTestIssuerKeys();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ uid: "pi-uid-710", username: "Pioneer710" }), { status: 200 }),
      ),
    );

    const store = new Map<string, string>();
    const env: EnvBindings = {
      ISSUER_PRIVATE_KEY: keys.privateKeyB64,
      ISSUER_PUBLIC_KEY: keys.publicKeyB64,
      PASSPORTS: {
        get: async (k) => store.get(k) ?? null,
        put: async (k, v) => {
          store.set(k, v);
        },
      },
    };

    const issueReq = new Request("https://piverify.axiomid.app/api/v1/passport/issue", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer real-pi-token",
      },
      body: JSON.stringify({ attributes: { tier: "sovereign" } }),
    });
    const issueRes = await worker.fetch(issueReq, env);
    expect(issueRes.status).toBe(200);

    const issued = (await issueRes.json()) as {
      success: boolean;
      did: string;
      passport: Record<string, unknown> & {
        proof: { verificationMethod: string; proofValue: string };
      };
    };
    expect(issued.success).toBe(true);
    expect(issued.did).toBe("did:axiom:pi:pi-uid-710");
    expect(issued.passport.proof.verificationMethod).toBe("did:axiom:piverify-issuer#keys-1");

    // Verify cryptographic signature against the persistent issuer public key
    const { proof, ...unsignedVc } = issued.passport;
    const validSig = await crypto.subtle.verify(
      { name: "Ed25519" },
      keys.publicKey,
      base64ToBytes(proof.proofValue),
      new TextEncoder().encode(JSON.stringify(canonicalizeValue(unsignedVc))),
    );
    expect(validSig).toBe(true);

    // Resolve issued DID
    const resolveRes = await worker.fetch(
      new Request("https://piverify.axiomid.app/did:axiom:pi:pi-uid-710"),
      env,
    );
    expect(resolveRes.status).toBe(200);
    const resolved = (await resolveRes.json()) as {
      id: string;
      passport: { credentialSubject: { username: string } };
    };
    expect(resolved.passport.credentialSubject.username).toBe("Pioneer710");

    // Unknown DID returns 404 (not 200 with null)
    const missingRes = await worker.fetch(
      new Request("https://piverify.axiomid.app/did:axiom:pi:nonexistent"),
      env,
    );
    expect(missingRes.status).toBe(404);
  });

  it("PiNetworkAgentBridge.verifyPayment fails closed and uses Key PI_API_KEY header", async () => {
    const payment = {
      paymentId: "pay-1",
      amount: 5,
      memo: "test",
      metadata: {},
      uid: "pi-uid-1",
    };

    // Missing PI_API_KEY -> fail closed
    const noKey = await PiNetworkAgentBridge.verifyPayment({}, payment);
    expect(noKey.success).toBe(false);

    // Network error -> fail closed (NEVER return fake pi_sandbox tx)
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network down")));
    const netErr = await PiNetworkAgentBridge.verifyPayment({ PI_API_KEY: "secret_key" }, payment);
    expect(netErr.success).toBe(false);
    expect(netErr.txHash).toBe("");

    // Valid Pi Platform API response -> succeeds and sends Authorization: Key <PI_API_KEY>
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          identifier: "pay-1",
          user_uid: "pi-uid-1",
          amount: 5,
          status: { developer_completed: true, cancelled: false },
          transaction: { txid: "stellar_tx_abc", verified: true },
        }),
        { status: 200 },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    const ok = await PiNetworkAgentBridge.verifyPayment({ PI_API_KEY: "secret_key" }, payment);
    expect(ok).toEqual({ success: true, txHash: "stellar_tx_abc" });
    expect(fetchMock).toHaveBeenCalledWith(
      "https://api.minepi.com/v2/payments/pay-1",
      expect.objectContaining({
        headers: { Authorization: "Key secret_key" },
      }),
    );
  });

  it("KYAPassportEngine refuses unverified KYC and persists issuer-signed KYA passport", async () => {
    const keys = await createTestIssuerKeys();
    const store = new Map<string, string>();
    const env: EnvBindings = {
      ISSUER_PRIVATE_KEY: keys.privateKeyB64,
      PASSPORTS: {
        get: async (k) => store.get(k) ?? null,
        put: async (k, v) => {
          store.set(k, v);
        },
      },
    };

    await expect(
      KYAPassportEngine.issueKYAPassport(env, {
        humanPiUid: "u1",
        humanUsername: "alice",
        kycVerified: false,
        agentName: "Bot",
        agentRole: "auditor",
        agentCapabilities: ["verify"],
      }),
    ).rejects.toThrow("verified Pi KYC");

    const issued = await KYAPassportEngine.issueKYAPassport(env, {
      humanPiUid: "u1",
      humanUsername: "alice",
      kycVerified: true,
      agentName: "Bot",
      agentRole: "auditor",
      agentCapabilities: ["verify"],
    });
    expect(issued.success).toBe(true);
    expect(store.has(`passport:${issued.agentDID}`)).toBe(true);
  });

  it("exposes Pi Sign-In & PiVerify external discovery config with open bearer CORS", async () => {
    const res = await worker.fetch(
      new Request("https://piverify.axiomid.app/.well-known/piverify.json", {
        headers: { Origin: "https://external-partner.example" },
      }),
      { PI_VERIFY_API_KEY: "pv_live_key", PI_OAUTH_CLIENT_ID: "axiomid-client" },
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
    const config = (await res.json()) as {
      didFormat: string;
      piSignIn: { authorizeUrl: string; clientIdConfigured: boolean; hostedClaimBridge: string };
      piVerify: { enabled: boolean; supportedChannels: string[] };
    };
    expect(config.didFormat).toBe("did:axiom:pi:<uid>");
    expect(config.piSignIn.authorizeUrl).toBe("https://accounts.pinet.com/oauth/authorize");
    expect(config.piSignIn.clientIdConfigured).toBe(true);
    expect(config.piSignIn.hostedClaimBridge).toBe("https://axiomid.app/claim");
    expect(config.piVerify.enabled).toBe(true);
    expect(config.piVerify.supportedChannels).toEqual(["pi_signin", "pi_browser"]);
  });

  it("issues & cryptographically verifies KYA passport for external Web2/Web3 Pi Sign-In + PiVerify user", async () => {
    const keys = await createTestIssuerKeys();
    const store = new Map<string, string>();
    const env: EnvBindings = {
      ISSUER_PRIVATE_KEY: keys.privateKeyB64,
      ISSUER_PUBLIC_KEY: keys.publicKeyB64,
      PI_VERIFY_API_KEY: "pv_secret_123",
      PASSPORTS: {
        get: async (k) => store.get(k) ?? null,
        put: async (k, v) => {
          store.set(k, v);
        },
      },
    };

    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const target = String(input);
      if (target.endsWith("/v2/me")) {
        return new Response(
          JSON.stringify({ uid: "ext-pioneer-99", username: "ExternalPioneer", kyc_verified: false }),
          { status: 200 },
        );
      }
      if (target.includes("/verify")) {
        return new Response(JSON.stringify({ verified: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    // 1. Issue KYA passport for an external app user authenticated via Pi Sign-In + verified by PiVerify
    const issueRes = await worker.fetch(
      new Request("https://piverify.axiomid.app/api/v1/kya/issue", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer external-pi-signin-token",
          Origin: "https://external-ai.example",
        },
        body: JSON.stringify({
          agentName: "External Research Copilot",
          agentRole: "research-delegate",
          agentCapabilities: ["mcp:read", "web:verify"],
          authChannel: "pi_signin",
          externalApp: { name: "External AI", origin: "https://external-ai.example/app" },
        }),
      }),
      env,
    );
    expect(issueRes.status).toBe(200);
    expect(issueRes.headers.get("Access-Control-Allow-Origin")).toBe("*");

    const issued = (await issueRes.json()) as {
      success: boolean;
      humanDID: string;
      agentDID: string;
      kycProvider: string;
      authChannel: string;
      externalApp: { name: string; origin: string };
      passport: Record<string, unknown>;
    };
    expect(issued.success).toBe(true);
    expect(issued.humanDID).toBe("did:axiom:pi:ext-pioneer-99");
    expect(issued.agentDID).toMatch(/^did:axiom:agent:/);
    expect(issued.kycProvider).toBe("PiVerify");
    expect(issued.authChannel).toBe("pi_signin");
    expect(issued.externalApp).toEqual({ name: "External AI", origin: "https://external-ai.example" });
    expect(store.has(`passport:${issued.agentDID}`)).toBe(true);
    expect(store.has(`passport:${issued.humanDID}`)).toBe(true);

    // 2. Cryptographically verify the issued KYA VC via /api/v1/kya/verify
    const verifyRes = await worker.fetch(
      new Request("https://piverify.axiomid.app/api/v1/kya/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passport: issued.passport }),
      }),
      env,
    );
    expect(verifyRes.status).toBe(200);
    const verified = (await verifyRes.json()) as {
      valid: boolean;
      humanDid: string;
      agentDid: string;
      kycVerified: boolean;
      kycProvider: string;
      authChannel: string;
    };
    expect(verified.valid).toBe(true);
    expect(verified.humanDid).toBe("did:axiom:pi:ext-pioneer-99");
    expect(verified.agentDid).toBe(issued.agentDID);
    expect(verified.kycVerified).toBe(true);
    expect(verified.kycProvider).toBe("PiVerify");
    expect(verified.authChannel).toBe("pi_signin");

    // 3. Reject tampered passport signature
    const tampered = {
      ...issued.passport,
      credentialSubject: {
        ...(issued.passport.credentialSubject as Record<string, unknown>),
        agentName: "Hijacked Bot",
      },
    };
    const tamperRes = await worker.fetch(
      new Request("https://piverify.axiomid.app/api/v1/kya/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passport: tampered }),
      }),
      env,
    );
    expect(tamperRes.status).toBe(200);
    const tamperBody = (await tamperRes.json()) as { valid: boolean };
    expect(tamperBody.valid).toBe(false);
  });

  it("refuses KYA issuance with 403 KYC_REQUIRED when human KYC is unverified (never trusts client flag) and rejects unsafe externalApp origin", async () => {
    const keys = await createTestIssuerKeys();
    const env: EnvBindings = {
      ISSUER_PRIVATE_KEY: keys.privateKeyB64,
    };
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({ uid: "unverified-1", username: "NewUser", kyc_verified: false }),
            { status: 200 },
          ),
        ),
      ),
    );

    // Human verification returns PENDING (not VERIFIED) with canonical did:axiom:pi:<uid>
    const verifyHumanRes = await worker.fetch(
      new Request("https://piverify.axiomid.app/api/v1/piverify/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer valid-token",
        },
        body: JSON.stringify({ authChannel: "pi_signin" }),
      }),
      env,
    );
    expect(verifyHumanRes.status).toBe(200);
    const verifyHumanBody = (await verifyHumanRes.json()) as {
      verified: boolean;
      kycStatus: string;
      humanDid: string;
      authChannel: string;
    };
    expect(verifyHumanBody.verified).toBe(false);
    expect(verifyHumanBody.kycStatus).toBe("PENDING");
    expect(verifyHumanBody.humanDid).toBe("did:axiom:pi:unverified-1");
    expect(verifyHumanBody.authChannel).toBe("pi_signin");

    // Unsafe externalApp origin -> 400
    const badOriginRes = await worker.fetch(
      new Request("https://piverify.axiomid.app/api/v1/kya/issue", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer valid-token",
        },
        body: JSON.stringify({
          agentName: "Bot",
          externalApp: { name: "Evil", origin: "javascript:alert(1)" },
        }),
      }),
      env,
    );
    expect(badOriginRes.status).toBe(400);

    // Client tries to spoof kycVerified: true -> still 403 KYC_REQUIRED
    const unverifiedRes = await worker.fetch(
      new Request("https://piverify.axiomid.app/api/v1/kya/issue", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer valid-token",
        },
        body: JSON.stringify({
          agentName: "Bot",
          kycVerified: true,
          authChannel: "pi_signin",
        }),
      }),
      env,
    );
    expect(unverifiedRes.status).toBe(403);
    const body = (await unverifiedRes.json()) as { code: string; humanDid: string };
    expect(body.code).toBe("KYC_REQUIRED");
    expect(body.humanDid).toBe("did:axiom:pi:unverified-1");
  });
});
