import {
  KYAPassportEngine,
  type ExternalAppAttestation,
  type KycProviderName,
  type PiAuthChannel,
} from "./kya-passport-engine";
import { PiNetworkAgentBridge } from "./pi-sdk-bridge";

export interface EnvBindings {
  AI?: {
    run(model: string, input: Record<string, unknown>): Promise<unknown>;
  };
  PASSPORTS?: {
    get(key: string): Promise<string | null>;
    put(key: string, value: string): Promise<void>;
  };
  ISSUER_PRIVATE_KEY?: string;
  ISSUER_PUBLIC_KEY?: string;
  PI_API_KEY?: string;
  PI_API_BASE_URL?: string;
  PI_VERIFY_API_KEY?: string;
  PI_VERIFY_API_BASE_URL?: string;
  PI_OAUTH_CLIENT_ID?: string;
  AXIOMID_CLAIM_URL?: string;
}

export interface VerifiedPiIdentity {
  uid: string;
  username: string;
  kycVerified: boolean;
  accessToken: string;
}

const ISSUER_DID = "did:axiom:piverify-issuer";
const MAX_JSON_BYTES = 16 * 1024;
const MAX_AUDIO_BYTES = 5 * 1024 * 1024;
const MAX_TEXT_LENGTH = 2000;
const MAX_HISTORY_ITEMS = 20;

const ALLOWED_ORIGIN_PATTERNS = [
  /^https:\/\/axiomid\.app$/i,
  /^https:\/\/[a-z0-9-]+\.axiomid\.app$/i,
  /^https:\/\/(?:[a-z0-9-]+\.)?minepi\.com$/i,
  /^https:\/\/(?:[a-z0-9-]+\.)?pinet\.com$/i,
];

function buildCorsHeaders(req: Request, publicBearer = false): Record<string, string> {
  if (publicBearer) {
    return {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, x-pi-access-token",
      "X-Content-Type-Options": "nosniff",
    };
  }
  const origin = req.headers.get("Origin");
  const isAllowed = origin ? ALLOWED_ORIGIN_PATTERNS.some((re) => re.test(origin)) : false;
  return {
    "Access-Control-Allow-Origin": isAllowed && origin ? origin : "https://axiomid.app",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, x-pi-access-token",
    "Vary": "Origin",
    "X-Content-Type-Options": "nosniff",
  };
}

function isPublicBearerPath(pathname: string): boolean {
  return (
    pathname === "/" ||
    pathname === "/health" ||
    pathname === "/.well-known/did.json" ||
    pathname === "/.well-known/piverify.json" ||
    pathname.startsWith("/api/v1/piverify/") ||
    pathname.startsWith("/api/v1/kya/") ||
    pathname.startsWith("/did:axiom:")
  );
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(input: string): Uint8Array {
  const cleaned = input
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>).sort()) {
    const val = (value as Record<string, unknown>)[key];
    if (val !== undefined) {
      sorted[key] = canonicalizeValue(val);
    }
  }
  return sorted;
}

/**
 * Imports the persistent Ed25519 PKCS#8 issuer private key from `env.ISSUER_PRIVATE_KEY`.
 * Fails closed when unset or malformed — never falls back to ephemeral random keys.
 */
export async function importIssuerPrivateKey(rawKey?: string): Promise<CryptoKey | null> {
  if (!rawKey || !rawKey.trim()) {
    return null;
  }
  try {
    const pkcs8Bytes = base64ToBytes(rawKey);
    return await crypto.subtle.importKey(
      "pkcs8",
      pkcs8Bytes,
      { name: "Ed25519" },
      false,
      ["sign"],
    );
  } catch {
    return null;
  }
}

export async function importIssuerPublicKey(rawKey?: string): Promise<CryptoKey | null> {
  if (!rawKey || !rawKey.trim()) {
    return null;
  }
  try {
    const spkiBytes = base64ToBytes(rawKey);
    return await crypto.subtle.importKey(
      "spki",
      spkiBytes,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
  } catch {
    return null;
  }
}

function extractPiAccessToken(req: Request): string | null {
  const authHeader = req.headers.get("Authorization");
  if (authHeader?.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }
  const piHeader = req.headers.get("x-pi-access-token")?.trim();
  return piHeader || null;
}

/**
 * Verifies a caller's Pi access token server-side via Pi Platform API `/v2/me`.
 * Fails closed on missing token, invalid response, or network timeout.
 */
export async function authenticatePiRequest(
  req: Request,
  env: EnvBindings,
  publicBearer = false,
): Promise<{ identity: VerifiedPiIdentity; error: null } | { identity: null; error: Response }> {
  const corsHeaders = buildCorsHeaders(req, publicBearer);
  const token = extractPiAccessToken(req);
  if (!token) {
    return {
      identity: null,
      error: Response.json(
        { error: "Authentication required (Authorization: Bearer <pi_token> or x-pi-access-token)" },
        { status: 401, headers: corsHeaders },
      ),
    };
  }

  const baseUrl = env.PI_API_BASE_URL || "https://api.minepi.com";
  try {
    const resp = await fetch(`${baseUrl}/v2/me`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });

    if (!resp.ok) {
      return {
        identity: null,
        error: Response.json({ error: "Invalid or expired Pi access token" }, { status: 401, headers: corsHeaders }),
      };
    }

    const data = (await resp.json()) as {
      uid?: unknown;
      username?: unknown;
      kyc_verified?: unknown;
    };
    if (typeof data.uid !== "string" || !data.uid.trim()) {
      return {
        identity: null,
        error: Response.json({ error: "Pi identity response missing uid" }, { status: 401, headers: corsHeaders }),
      };
    }

    const username =
      typeof data.username === "string" && data.username.trim()
        ? data.username.trim()
        : "Pioneer";

    return {
      identity: {
        uid: data.uid.trim(),
        username,
        kycVerified: data.kyc_verified === true,
        accessToken: token,
      },
      error: null,
    };
  } catch {
    return {
      identity: null,
      error: Response.json(
        { error: "Failed to verify Pi access token upstream" },
        { status: 401, headers: corsHeaders },
      ),
    };
  }
}

async function verifyHumanKycServerSide(
  env: EnvBindings,
  identity: VerifiedPiIdentity,
  paymentProof?: { paymentId?: unknown; amount?: unknown },
): Promise<{ kycVerified: boolean; kycProvider: KycProviderName; paymentTxHash?: string }> {
  if (identity.kycVerified) {
    return { kycVerified: true, kycProvider: "PiNetworkKYC" };
  }

  if (env.PI_VERIFY_API_KEY && env.PI_VERIFY_API_KEY.trim()) {
    let piVerifyBase = env.PI_VERIFY_API_BASE_URL || "https://piverify.minepi.com/api/v1";
    while (piVerifyBase.endsWith("/")) {
      piVerifyBase = piVerifyBase.slice(0, -1);
    }
    try {
      const resp = await fetch(`${piVerifyBase}/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${env.PI_VERIFY_API_KEY.trim()}`,
        },
        body: JSON.stringify({ uid: identity.uid, access_token: identity.accessToken }),
        signal: AbortSignal.timeout(8000),
      });
      if (resp.ok) {
        const raw = (await resp.json().catch(() => null)) as Record<string, unknown> | null;
        if (raw && raw.verified === true) {
          return { kycVerified: true, kycProvider: "PiVerify" };
        }
      }
    } catch {
      // Fail closed and continue to optional Mainnet payment verification
    }
  }

  if (
    paymentProof &&
    typeof paymentProof.paymentId === "string" &&
    paymentProof.paymentId.trim() &&
    typeof paymentProof.amount === "number" &&
    Number.isFinite(paymentProof.amount) &&
    paymentProof.amount > 0
  ) {
    const paymentResult = await PiNetworkAgentBridge.verifyPayment(env, {
      paymentId: paymentProof.paymentId.trim(),
      amount: paymentProof.amount,
      memo: "KYA verification proof",
      metadata: {},
      uid: identity.uid,
    });
    if (paymentResult.success && paymentResult.txHash) {
      return {
        kycVerified: true,
        kycProvider: "PiMainnetPaymentProof",
        paymentTxHash: paymentResult.txHash,
      };
    }
  }

  return { kycVerified: false, kycProvider: "PiNetworkKYC" };
}

function validateExternalApp(
  raw: unknown,
): { value?: ExternalAppAttestation; error?: string } {
  if (raw === undefined || raw === null) {
    return {};
  }
  if (typeof raw !== "object" || Array.isArray(raw)) {
    return { error: "externalApp must be an object with name and https origin" };
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.name !== "string" || !obj.name.trim() || obj.name.trim().length > 80) {
    return { error: "externalApp.name must be a non-empty string up to 80 characters" };
  }
  if (typeof obj.origin !== "string" || !obj.origin.trim()) {
    return { error: "externalApp.origin must be a valid HTTPS origin" };
  }
  try {
    const parsed = new URL(obj.origin.trim());
    const isLocalhost = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocalhost)) {
      return { error: "externalApp.origin must use https://" };
    }
    return {
      value: {
        name: obj.name.trim(),
        origin: parsed.origin,
      },
    };
  } catch {
    return { error: "externalApp.origin is not a valid URL" };
  }
}

async function readBoundedJson(
  req: Request,
  corsHeaders: Record<string, string>,
): Promise<{ data: Record<string, unknown>; error: null } | { data: null; error: Response }> {
  const raw = await req.text();
  if (new TextEncoder().encode(raw).byteLength > MAX_JSON_BYTES) {
    return {
      data: null,
      error: Response.json({ error: "Request body exceeds 16KB limit" }, { status: 413, headers: corsHeaders }),
    };
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return {
        data: null,
        error: Response.json({ error: "JSON object body required" }, { status: 400, headers: corsHeaders }),
      };
    }
    return { data: parsed as Record<string, unknown>, error: null };
  } catch {
    return {
      data: null,
      error: Response.json({ error: "Invalid JSON body" }, { status: 400, headers: corsHeaders }),
    };
  }
}

export default {
  async fetch(req: Request, env: EnvBindings = {}): Promise<Response> {
    const url = new URL(req.url);
    const publicBearer = isPublicBearerPath(url.pathname);
    const corsHeaders = buildCorsHeaders(req, publicBearer);

    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // ── Health check ──
    if (url.pathname === "/health" || url.pathname === "/") {
      return Response.json(
        {
          status: "healthy",
          service: "axiomid-piverify",
          version: "1.2.0",
          capabilities: [
            "pi-signin-oauth",
            "piverify-kyc-attestation",
            "kya-passport-ed25519",
            "did-axiom-pi-resolution",
          ],
          endpoints: {
            config: "/api/v1/piverify/config",
            discovery: "/.well-known/piverify.json",
            issuerDid: "/.well-known/did.json",
            verifyHuman: "POST /api/v1/piverify/verify",
            issueKya: "POST /api/v1/kya/issue",
            verifyKya: "POST /api/v1/kya/verify",
            resolveDid: "GET /did:axiom:pi:<uid>",
          },
        },
        { headers: corsHeaders },
      );
    }

    // ── PiVerify & Pi Sign-In External App Discovery (/.well-known/piverify.json & /api/v1/piverify/config) ──
    if (
      (url.pathname === "/.well-known/piverify.json" || url.pathname === "/api/v1/piverify/config") &&
      req.method === "GET"
    ) {
      return Response.json(
        {
          service: "axiomid-piverify",
          version: "1.2.0",
          issuerDid: ISSUER_DID,
          didFormat: "did:axiom:pi:<uid>",
          agentDidFormat: "did:axiom:agent:<id>",
          piSignIn: {
            authorizeUrl: "https://accounts.pinet.com/oauth/authorize",
            responseType: "token",
            defaultScopes: ["username"],
            clientIdConfigured: Boolean(env.PI_OAUTH_CLIENT_ID),
            hostedClaimBridge: env.AXIOMID_CLAIM_URL || "https://axiomid.app/claim",
          },
          piVerify: {
            enabled: Boolean(env.PI_VERIFY_API_KEY),
            supportedChannels: ["pi_signin", "pi_browser"],
            supportedKycProviders: ["PiVerify", "PiNetworkKYC", "PiMainnetPaymentProof"],
          },
          endpoints: {
            verifyHuman: "https://piverify.axiomid.app/api/v1/piverify/verify",
            issueKya: "https://piverify.axiomid.app/api/v1/kya/issue",
            verifyKya: "https://piverify.axiomid.app/api/v1/kya/verify",
            resolveDid: "https://piverify.axiomid.app/did:axiom:pi:<uid>",
            issuerDidDocument: "https://piverify.axiomid.app/.well-known/did.json",
          },
        },
        { headers: corsHeaders },
      );
    }

    // ── External & Pi Browser Human Verification (/api/v1/piverify/verify) ──
    if (url.pathname === "/api/v1/piverify/verify" && req.method === "POST") {
      const auth = await authenticatePiRequest(req, env, true);
      if (auth.error) return auth.error;

      let authChannel: PiAuthChannel = "pi_signin";
      let paymentProof: { paymentId?: unknown; amount?: unknown } | undefined;
      const contentLength = req.headers.get("content-length");
      if (contentLength !== "0") {
        const parsed = await readBoundedJson(req, corsHeaders);
        if (!parsed.error) {
          if (parsed.data.authChannel === "pi_browser" || parsed.data.authChannel === "pi_signin") {
            authChannel = parsed.data.authChannel;
          }
          if (parsed.data.payment && typeof parsed.data.payment === "object") {
            paymentProof = parsed.data.payment as { paymentId?: unknown; amount?: unknown };
          }
        }
      }

      const kyc = await verifyHumanKycServerSide(env, auth.identity, paymentProof);
      const humanDid = `did:axiom:pi:${encodeURIComponent(auth.identity.uid)}`;

      return Response.json(
        {
          success: true,
          verified: kyc.kycVerified,
          kycStatus: kyc.kycVerified ? "VERIFIED" : "PENDING",
          kycProvider: kyc.kycProvider,
          authChannel,
          humanDid,
          uid: auth.identity.uid,
          username: auth.identity.username,
          ...(kyc.paymentTxHash ? { paymentTxHash: kyc.paymentTxHash } : {}),
        },
        { headers: corsHeaders },
      );
    }

    // ── External & Pi Browser KYA Passport Issuance (/api/v1/kya/issue) ──
    if (url.pathname === "/api/v1/kya/issue" && req.method === "POST") {
      const auth = await authenticatePiRequest(req, env, true);
      if (auth.error) return auth.error;

      const parsed = await readBoundedJson(req, corsHeaders);
      if (parsed.error) return parsed.error;

      const agentName =
        typeof parsed.data.agentName === "string" && parsed.data.agentName.trim()
          ? parsed.data.agentName.trim().slice(0, 80)
          : "";
      if (!agentName) {
        return Response.json(
          { error: "agentName is required (1-80 chars)" },
          { status: 400, headers: corsHeaders },
        );
      }

      const agentRole =
        typeof parsed.data.agentRole === "string" && parsed.data.agentRole.trim()
          ? parsed.data.agentRole.trim().slice(0, 80)
          : "autonomous-agent";

      const rawCapabilities = Array.isArray(parsed.data.agentCapabilities)
        ? parsed.data.agentCapabilities
        : [];
      const agentCapabilities = rawCapabilities
        .filter((c): c is string => typeof c === "string" && c.trim().length > 0)
        .map((c) => c.trim().slice(0, 64))
        .slice(0, 20);

      const authChannel: PiAuthChannel =
        parsed.data.authChannel === "pi_signin" ? "pi_signin" : "pi_browser";

      const externalAppCheck = validateExternalApp(parsed.data.externalApp);
      if (externalAppCheck.error) {
        return Response.json({ error: externalAppCheck.error }, { status: 400, headers: corsHeaders });
      }

      const paymentProof =
        parsed.data.payment && typeof parsed.data.payment === "object"
          ? (parsed.data.payment as { paymentId?: unknown; amount?: unknown })
          : undefined;

      // Never trust client-supplied kycVerified — compute strictly server-side
      const kyc = await verifyHumanKycServerSide(env, auth.identity, paymentProof);
      const humanDid = `did:axiom:pi:${encodeURIComponent(auth.identity.uid)}`;
      if (!kyc.kycVerified) {
        return Response.json(
          {
            error:
              "Verified Pi KYC (via PiVerify, Pi Network KYC, or Mainnet payment proof) is required before delegating an AI agent",
            code: "KYC_REQUIRED",
            humanDid,
            kycStatus: "PENDING",
          },
          { status: 403, headers: corsHeaders },
        );
      }

      try {
        const issued = await KYAPassportEngine.issueKYAPassport(env, {
          humanPiUid: auth.identity.uid,
          humanUsername: auth.identity.username,
          kycVerified: true,
          kycProvider: kyc.kycProvider,
          authChannel,
          externalApp: externalAppCheck.value,
          agentName,
          agentRole,
          agentCapabilities,
        });
        return Response.json(issued, { headers: corsHeaders });
      } catch (err) {
        const message = err instanceof Error ? err.message : "Failed to issue KYA passport";
        const status = message.includes("ISSUER_PRIVATE_KEY") ? 503 : 500;
        return Response.json({ error: message }, { status, headers: corsHeaders });
      }
    }

    // ── Cryptographic KYA Passport Verification (/api/v1/kya/verify) ──
    if (url.pathname === "/api/v1/kya/verify" && req.method === "POST") {
      const parsed = await readBoundedJson(req, corsHeaders);
      if (parsed.error) return parsed.error;

      let passport: Record<string, unknown> | null = null;
      if (parsed.data.passport && typeof parsed.data.passport === "object" && !Array.isArray(parsed.data.passport)) {
        passport = parsed.data.passport as Record<string, unknown>;
      } else if (typeof parsed.data.did === "string" && parsed.data.did.startsWith("did:axiom:")) {
        const stored = env.PASSPORTS ? await env.PASSPORTS.get(`passport:${parsed.data.did.trim()}`) : null;
        if (!stored) {
          return Response.json(
            { valid: false, error: "DID passport not found" },
            { status: 404, headers: corsHeaders },
          );
        }
        try {
          passport = JSON.parse(stored) as Record<string, unknown>;
        } catch {
          return Response.json(
            { valid: false, error: "Stored passport corrupted" },
            { status: 500, headers: corsHeaders },
          );
        }
      } else {
        return Response.json(
          { valid: false, error: "Provide either passport object or did (did:axiom:...)" },
          { status: 400, headers: corsHeaders },
        );
      }

      try {
        const verification = await KYAPassportEngine.verifyPassportSignature(env, passport);
        const subject = (passport.credentialSubject ?? {}) as Record<string, unknown>;
        const sponsor = (subject.humanSponsor ?? {}) as Record<string, unknown>;

        return Response.json(
          {
            valid: verification.valid,
            ...(verification.reason ? { reason: verification.reason } : {}),
            issuer: passport.issuer ?? null,
            agentDid: typeof subject.id === "string" ? subject.id : null,
            humanDid: typeof sponsor.did === "string" ? sponsor.did : (typeof subject.id === "string" ? subject.id : null),
            kycVerified: sponsor.kycVerified === true,
            kycProvider: typeof sponsor.kycProvider === "string" ? sponsor.kycProvider : null,
            authChannel: typeof subject.authChannel === "string" ? subject.authChannel : null,
            externalApp: subject.externalApp ?? null,
          },
          { headers: corsHeaders },
        );
      } catch (err) {
        const message = err instanceof Error ? err.message : "Verification unavailable";
        return Response.json({ valid: false, error: message }, { status: 503, headers: corsHeaders });
      }
    }

    // ── Issuer DID Document (/.well-known/did.json) ──
    if (url.pathname === "/.well-known/did.json" && req.method === "GET") {
      if (!env.ISSUER_PUBLIC_KEY) {
        return Response.json(
          { error: "Issuer public key not configured" },
          { status: 503, headers: corsHeaders },
        );
      }
      const spkiClean = env.ISSUER_PUBLIC_KEY
        .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
        .replace(/-----END [A-Z0-9 ]+-----/g, "")
        .replace(/\s+/g, "");
      return Response.json(
        {
          "@context": ["https://www.w3.org/ns/did/v1"],
          id: ISSUER_DID,
          verificationMethod: [
            {
              id: `${ISSUER_DID}#keys-1`,
              type: "Ed25519VerificationKey2020",
              controller: ISSUER_DID,
              publicKeySpkiBase64: spkiClean,
            },
          ],
          assertionMethod: [`${ISSUER_DID}#keys-1`],
        },
        { headers: corsHeaders },
      );
    }

    // ── 1. SSE Streaming AI Chat Endpoint (/api/v1/chat) — Auth Required ──
    if (url.pathname === "/api/v1/chat" && req.method === "POST") {
      const auth = await authenticatePiRequest(req, env);
      if (auth.error) return auth.error;

      if (!env.AI) {
        return Response.json({ error: "Cloudflare Workers AI not bound" }, { status: 503, headers: corsHeaders });
      }

      const parsed = await readBoundedJson(req, corsHeaders);
      if (parsed.error) return parsed.error;

      const message = parsed.data.message;
      if (typeof message !== "string" || !message.trim() || message.length > MAX_TEXT_LENGTH) {
        return Response.json(
          { error: `message must be a non-empty string up to ${MAX_TEXT_LENGTH} characters` },
          { status: 400, headers: corsHeaders },
        );
      }

      const rawHistory = Array.isArray(parsed.data.history) ? parsed.data.history : [];
      const history: Array<{ role: "user" | "assistant"; content: string }> = [];
      for (const item of rawHistory.slice(-MAX_HISTORY_ITEMS)) {
        if (
          typeof item === "object" &&
          item !== null &&
          ((item as Record<string, unknown>).role === "user" ||
            (item as Record<string, unknown>).role === "assistant") &&
          typeof (item as Record<string, unknown>).content === "string"
        ) {
          history.push({
            role: (item as Record<string, unknown>).role as "user" | "assistant",
            content: ((item as Record<string, unknown>).content as string).slice(0, MAX_TEXT_LENGTH),
          });
        }
      }

      const messages = [
        {
          role: "system",
          content:
            "You are AxiomID Passport Agent. You guide users through zero-cost identity verification and passport issuance.",
        },
        ...history,
        { role: "user", content: message },
      ];

      const model = (env as unknown as { DEFAULT_MODEL?: string }).DEFAULT_MODEL || "@cf/zai-org/glm-4.7-flash";
      const stream = (await env.AI.run(model as Parameters<typeof env.AI.run>[0], {
        messages,
        stream: true,
      })) as BodyInit;

      return new Response(stream, {
        headers: {
          ...corsHeaders,
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          "Connection": "keep-alive",
        },
      });
    }

    // ── 2. Speech-to-Text Voice Endpoint (/api/v1/voice/stt) — Auth Required ──
    if (url.pathname === "/api/v1/voice/stt" && req.method === "POST") {
      const auth = await authenticatePiRequest(req, env);
      if (auth.error) return auth.error;

      if (!env.AI) {
        return Response.json({ error: "AI not bound" }, { status: 503, headers: corsHeaders });
      }

      const audioBuffer = await req.arrayBuffer();
      if (audioBuffer.byteLength === 0 || audioBuffer.byteLength > MAX_AUDIO_BYTES) {
        return Response.json(
          { error: `Audio payload must be between 1 byte and ${MAX_AUDIO_BYTES} bytes` },
          { status: 413, headers: corsHeaders },
        );
      }

      const input = new Uint8Array(audioBuffer);
      const result = (await env.AI.run("@cf/openai/whisper", { audio: [...input] })) as {
        text?: unknown;
      };
      return Response.json(
        { text: typeof result?.text === "string" ? result.text : "" },
        { headers: corsHeaders },
      );
    }

    // ── 3. Text-to-Speech Synthesis (/api/v1/voice/tts) — Auth Required ──
    if (url.pathname === "/api/v1/voice/tts" && req.method === "POST") {
      const auth = await authenticatePiRequest(req, env);
      if (auth.error) return auth.error;

      if (!env.AI) {
        return Response.json({ error: "AI not bound" }, { status: 503, headers: corsHeaders });
      }

      const parsed = await readBoundedJson(req, corsHeaders);
      if (parsed.error) return parsed.error;

      const text = parsed.data.text;
      if (typeof text !== "string" || !text.trim() || text.length > MAX_TEXT_LENGTH) {
        return Response.json(
          { error: `text must be a non-empty string up to ${MAX_TEXT_LENGTH} characters` },
          { status: 400, headers: corsHeaders },
        );
      }

      const result = (await env.AI.run("@cf/myshell/melotts-english", { prompt: text })) as BodyInit;
      return new Response(result, {
        headers: { ...corsHeaders, "Content-Type": "audio/mpeg" },
      });
    }

    // ── 4. Authenticated W3C Passport Issuance (/api/v1/passport/issue) ──
    if (url.pathname === "/api/v1/passport/issue" && req.method === "POST") {
      const auth = await authenticatePiRequest(req, env);
      if (auth.error) return auth.error;

      const issuerKey = await importIssuerPrivateKey(env.ISSUER_PRIVATE_KEY);
      if (!issuerKey) {
        return Response.json(
          { error: "Issuer signing key not configured" },
          { status: 503, headers: corsHeaders },
        );
      }

      const parsed = await readBoundedJson(req, corsHeaders);
      if (parsed.error) return parsed.error;

      const requestedPiUid = parsed.data.piUid;
      if (
        typeof requestedPiUid === "string" &&
        requestedPiUid.trim() !== "" &&
        requestedPiUid.trim() !== auth.identity.uid
      ) {
        return Response.json(
          { error: "Forbidden: cannot issue or overwrite passport for another Pi UID" },
          { status: 403, headers: corsHeaders },
        );
      }

      const attributes =
        typeof parsed.data.attributes === "object" &&
        parsed.data.attributes !== null &&
        !Array.isArray(parsed.data.attributes)
          ? (parsed.data.attributes as Record<string, unknown>)
          : {};

      const verifiedUid = auth.identity.uid;
      const did = `did:axiom:pi:${encodeURIComponent(verifiedUid)}`;

      const passportVC = {
        "@context": [
          "https://www.w3.org/2018/credentials/v1",
          "https://github.com/pai-list/openidentity.md/schema/openidentity.schema.json",
        ],
        id: `urn:uuid:${crypto.randomUUID()}`,
        type: ["VerifiableCredential", "OpenIdentityPassport"],
        issuer: ISSUER_DID,
        issuanceDate: new Date().toISOString(),
        credentialSubject: {
          id: did,
          username: auth.identity.username,
          piUid: verifiedUid,
          attributes,
          verificationMethod: "Ed25519Signature2020",
        },
      };

      const canonicalPayload = JSON.stringify(canonicalizeValue(passportVC));
      const signatureBuffer = await crypto.subtle.sign(
        { name: "Ed25519" },
        issuerKey,
        new TextEncoder().encode(canonicalPayload),
      );
      const proofSignature = bytesToBase64(new Uint8Array(signatureBuffer));

      const signedPassport = {
        ...passportVC,
        proof: {
          type: "Ed25519Signature2020",
          created: new Date().toISOString(),
          verificationMethod: `${ISSUER_DID}#keys-1`,
          proofPurpose: "assertionMethod",
          proofValue: proofSignature,
        },
      };

      if (env.PASSPORTS) {
        await env.PASSPORTS.put(`passport:${did}`, JSON.stringify(signedPassport));
      }

      return Response.json(
        { success: true, did, passport: signedPassport },
        { headers: corsHeaders },
      );
    }

    // ── 5. DID Resolution (/did:axiom:*) ──
    if (url.pathname.startsWith("/did:axiom:") && req.method === "GET") {
      let did: string;
      try {
        did = decodeURIComponent(url.pathname.slice(1));
      } catch {
        return Response.json({ error: "Malformed DID" }, { status: 400, headers: corsHeaders });
      }

      const stored = env.PASSPORTS ? await env.PASSPORTS.get(`passport:${did}`) : null;
      if (!stored) {
        return Response.json({ error: "DID passport not found", id: did }, { status: 404, headers: corsHeaders });
      }

      let passport: Record<string, unknown>;
      try {
        passport = JSON.parse(stored) as Record<string, unknown>;
      } catch {
        return Response.json({ error: "Stored passport record is corrupted" }, { status: 500, headers: corsHeaders });
      }

      return Response.json(
        {
          "@context": ["https://www.w3.org/ns/did/v1"],
          id: did,
          controller: ISSUER_DID,
          passport,
        },
        { headers: corsHeaders },
      );
    }

    return new Response("axiomid-piverify — Not Found", { status: 404, headers: corsHeaders });
  },
};
