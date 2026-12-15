import {
  type EnvBindings,
  canonicalizeValue,
  importIssuerPrivateKey,
  importIssuerPublicKey,
  base64ToBytes,
} from "./index";

export type KycProviderName = "PiVerify" | "PiNetworkKYC" | "PiMainnetPaymentProof";
export type PiAuthChannel = "pi_signin" | "pi_browser";

export interface ExternalAppAttestation {
  name: string;
  origin: string;
}

export interface KYAPassportRequest {
  humanPiUid: string;          // Verified via Pi Network /v2/me
  humanUsername: string;       // Pi Pioneer Username
  kycVerified: boolean;        // Explicit server-verified KYC state (never assumed)
  kycProvider?: KycProviderName;
  authChannel?: PiAuthChannel;
  externalApp?: ExternalAppAttestation;
  agentName: string;           // Name of AI Agent
  agentRole: string;           // Agent Specialty / Role
  agentCapabilities: string[]; // MCP Tools & Skills
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export class KYAPassportEngine {
  /**
   * Transforms server-verified Pi KYC into KYA (Know Your Agent), signing the
   * credential with the persistent issuer Ed25519 key (never an ephemeral key)
   * and persisting it into KV when bound.
   */
  static async issueKYAPassport(env: EnvBindings, req: KYAPassportRequest) {
    if (!req.kycVerified) {
      throw new Error("Human sponsor must have verified Pi KYC before issuing a KYA passport");
    }

    const issuerKey = await importIssuerPrivateKey(env.ISSUER_PRIVATE_KEY);
    if (!issuerKey) {
      throw new Error("Issuer signing key (ISSUER_PRIVATE_KEY) is not configured");
    }

    const humanDID = `did:axiom:pi:${encodeURIComponent(req.humanPiUid)}`;
    const agentUUID = crypto.randomUUID().slice(0, 8);
    const agentDID = `did:axiom:agent:${agentUUID}`;
    const issuerDID = "did:axiom:piverify-issuer";
    const kycProvider: KycProviderName = req.kycProvider ?? "PiNetworkKYC";
    const authChannel: PiAuthChannel = req.authChannel ?? "pi_browser";

    const kyaPassportVC = {
      "@context": [
        "https://www.w3.org/2018/credentials/v1",
        "https://github.com/pai-list/openidentity.md/schema/kya.schema.json",
      ],
      id: `urn:uuid:${crypto.randomUUID()}`,
      type: ["VerifiableCredential", "KnowYourAgentPassport"],
      issuer: issuerDID,
      issuanceDate: new Date().toISOString(),
      credentialSubject: {
        id: agentDID,
        agentName: req.agentName,
        agentRole: req.agentRole,
        capabilities: req.agentCapabilities,
        authChannel,
        ...(req.externalApp ? { externalApp: req.externalApp } : {}),
        humanSponsor: {
          did: humanDID,
          username: req.humanUsername,
          kycProvider,
          kycVerified: true,
        },
      },
    };

    const canonicalPayload = JSON.stringify(canonicalizeValue(kyaPassportVC));
    const sigBuffer = await crypto.subtle.sign(
      { name: "Ed25519" },
      issuerKey,
      new TextEncoder().encode(canonicalPayload),
    );
    const proofSignature = bytesToBase64(new Uint8Array(sigBuffer));

    const signedKYAPassport = {
      ...kyaPassportVC,
      proof: {
        type: "Ed25519Signature2020",
        created: new Date().toISOString(),
        verificationMethod: `${issuerDID}#keys-1`,
        proofPurpose: "assertionMethod",
        proofValue: proofSignature,
      },
    };

    if (env.PASSPORTS) {
      await env.PASSPORTS.put(`passport:${agentDID}`, JSON.stringify(signedKYAPassport));
      const existingHuman = await env.PASSPORTS.get(`passport:${humanDID}`);
      if (!existingHuman) {
        await env.PASSPORTS.put(
          `passport:${humanDID}`,
          JSON.stringify({
            ...signedKYAPassport,
            delegatedAgents: [agentDID],
          }),
        );
      }
    }

    return {
      success: true,
      agentDID,
      humanDID,
      kycProvider,
      authChannel,
      ...(req.externalApp ? { externalApp: req.externalApp } : {}),
      passport: signedKYAPassport,
    };
  }

  /**
   * Cryptographically verifies an Ed25519-signed KYA or OpenIdentity Verifiable Credential
   * against the configured persistent issuer public key (`env.ISSUER_PUBLIC_KEY`).
   */
  static async verifyPassportSignature(
    env: EnvBindings,
    passport: Record<string, unknown>,
  ): Promise<{ valid: boolean; reason?: string }> {
    const publicKey = await importIssuerPublicKey(env.ISSUER_PUBLIC_KEY);
    if (!publicKey) {
      throw new Error("Issuer public key (ISSUER_PUBLIC_KEY) is not configured");
    }

    const proof = passport.proof as Record<string, unknown> | undefined;
    if (!proof || typeof proof !== "object" || typeof proof.proofValue !== "string" || !proof.proofValue.trim()) {
      return { valid: false, reason: "Missing proofValue" };
    }

    const unsignedCopy: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(passport)) {
      if (k !== "proof" && k !== "delegatedAgents") {
        unsignedCopy[k] = v;
      }
    }

    try {
      const sigBytes = base64ToBytes(proof.proofValue);
      const canonicalPayload = JSON.stringify(canonicalizeValue(unsignedCopy));
      const valid = await crypto.subtle.verify(
        { name: "Ed25519" },
        publicKey,
        sigBytes,
        new TextEncoder().encode(canonicalPayload),
      );
      return valid ? { valid: true } : { valid: false, reason: "Invalid Ed25519 signature" };
    } catch {
      return { valid: false, reason: "Malformed signature encoding" };
    }
  }
}
