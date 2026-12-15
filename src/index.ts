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
}

export interface VerifiedPiIdentity {
  uid: string;
  username: string;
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

function buildCorsHeaders(req: Request): Record<string, string> {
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

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(input: string): Uint8Array {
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
): Promise<{ identity: VerifiedPiIdentity; error: null } | { identity: null; error: Response }> {
  const corsHeaders = buildCorsHeaders(req);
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

    const data = (await resp.json()) as { uid?: unknown; username?: unknown };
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
      identity: { uid: data.uid.trim(), username },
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
    const corsHeaders = buildCorsHeaders(req);

    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // ── Health check ──
    if (url.pathname === "/health" || url.pathname === "/") {
      return Response.json(
        { status: "healthy", service: "axiomid-piverify", version: "1.1.0" },
        { headers: corsHeaders },
      );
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

      const stream = (await env.AI.run("@cf/meta/llama-3.1-8b-instruct", {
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
