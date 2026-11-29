import { useRef, useState } from "react";
import { type CreateAccountRequest, type PortalAccount, PortalApiError, portalApi } from "./api.js";

/** Owns one creation attempt for the signed-in signer until the relay answers. */
export function useAccountCreation(signerId: string) {
  const request = useRef<CreateAccountRequest | null>(null);
  const inFlight = useRef(false);
  const [creating, setCreating] = useState(false);

  async function create(): Promise<PortalAccount | null> {
    if (inFlight.current) return null;
    inFlight.current = true;
    setCreating(true);
    try {
      request.current ??= {
        root_signer_id: signerId,
        creation_key: Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
          byte.toString(16).padStart(2, "0"),
        ).join(""),
      };
      const body = request.current;
      // The relay recognizes the creation key even if the first reply was lost.
      const account = await portalApi.createAccount(body).catch((error: unknown) => {
        if (error instanceof PortalApiError && error.code === "network_unavailable")
          return portalApi.createAccount(body);
        throw error;
      });
      request.current = null;
      return { ...account, role: "root", status: "active" };
    } finally {
      inFlight.current = false;
      setCreating(false);
    }
  }

  return { create, creating };
}
