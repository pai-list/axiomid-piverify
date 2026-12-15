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
});
