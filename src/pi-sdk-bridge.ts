import { type EnvBindings } from "./index";

export interface PiPaymentDTO {
  paymentId: string;
  amount: number;
  memo: string;
  metadata: Record<string, unknown>;
  uid: string;
}

export interface PiPaymentVerificationResult {
  success: boolean;
  txHash: string;
  error?: string;
}

interface PiPlatformPaymentResponse {
  identifier?: string;
  user_uid?: string;
  amount?: number;
  network?: string;
  status?: {
    developer_approved?: boolean;
    transaction_verified?: boolean;
    developer_completed?: boolean;
    cancelled?: boolean;
    user_cancelled?: boolean;
  };
  transaction?: {
    txid?: string;
    verified?: boolean;
  };
}

export class PiNetworkAgentBridge {
  /**
   * Initialize Pi SDK Client for Pi Browser dApp execution using dynamic sandbox detection.
   */
  static getFrontendScriptSnippet(): string {
    return `
    <script src="https://sdk.minepi.com/pi-sdk.js"></script>
    <script>
      const Pi = window.Pi;
      const isSandbox =
        window.location.hostname === "localhost" ||
        window.location.hostname.includes("sandbox") ||
        window.location.hostname.includes("testnet");
      Pi.init({ version: "2.0", sandbox: isSandbox });

      async function authenticatePiUser() {
        const scopes = ['username', 'payments', 'wallet_address'];
        function onIncompletePaymentFound(payment) {
          console.log("Incomplete Pi payment found:", payment);
        }
        const auth = await Pi.authenticate(scopes, onIncompletePaymentFound);
        return auth;
      }
    </script>
    `;
  }

  /**
   * Verifies a User-to-App (U2A) Pi payment strictly against Pi Platform API v2.
   *
   * Security boundary (fail-closed):
   * - Requires server-side `env.PI_API_KEY` (`Authorization: Key <PI_API_KEY>`).
   * - Validates HTTP 200, payer `user_uid`, `amount >= expected`, non-cancelled
   *   completed/verified status, and presence of a real blockchain `txid`.
   * - NEVER returns `success: true` on error, timeout, or non-200 response.
   */
  static async verifyPayment(
    env: EnvBindings,
    payment: PiPaymentDTO,
  ): Promise<PiPaymentVerificationResult> {
    if (!env.PI_API_KEY || !env.PI_API_KEY.trim()) {
      return { success: false, txHash: "", error: "PI_API_KEY not configured" };
    }
    if (!payment.paymentId || !payment.uid || payment.amount <= 0) {
      return { success: false, txHash: "", error: "Invalid payment verification parameters" };
    }

    const baseUrl = env.PI_API_BASE_URL || "https://api.minepi.com";
    const piApiUrl = `${baseUrl}/v2/payments/${encodeURIComponent(payment.paymentId)}`;

    try {
      const resp = await fetch(piApiUrl, {
        headers: { Authorization: `Key ${env.PI_API_KEY}` },
        signal: AbortSignal.timeout(5000),
      });

      if (!resp.ok) {
        return { success: false, txHash: "", error: `Pi API rejected payment (${resp.status})` };
      }

      const data = (await resp.json()) as PiPlatformPaymentResponse;
      if (data.user_uid !== payment.uid) {
        return { success: false, txHash: "", error: "Payment payer UID mismatch" };
      }
      if (typeof data.amount !== "number" || data.amount < payment.amount) {
        return { success: false, txHash: "", error: "Payment amount is insufficient" };
      }
      if (data.status?.cancelled || data.status?.user_cancelled) {
        return { success: false, txHash: "", error: "Payment was cancelled" };
      }
      if (typeof data.network === "string" && data.network.toLowerCase().includes("testnet")) {
        return { success: false, txHash: "", error: "Testnet payments do not satisfy Mainnet KYC proof" };
      }
      if (!data.status?.developer_completed && !data.transaction?.verified) {
        return { success: false, txHash: "", error: "Payment is not completed or verified" };
      }
      if (!data.transaction?.txid) {
        return { success: false, txHash: "", error: "Payment missing blockchain txid" };
      }

      return { success: true, txHash: data.transaction.txid };
    } catch {
      return { success: false, txHash: "", error: "Pi Platform API verification failed" };
    }
  }
}
