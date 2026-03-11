/**
 * React hooks for WebAuthn passkey authentication.
 *
 * Usage:
 * ```tsx
 * import { usePasskeyRegister, usePasskeyLogin, usePasskeyAuth } from "convex-passkey-auth/react";
 *
 * function App() {
 *   const { register, isRegistering, error: regError } = usePasskeyRegister();
 *   const { login, isLoggingIn, error: loginError } = usePasskeyLogin();
 *   const { user, isAuthenticated, isLoading, logout } = usePasskeyAuth();
 * }
 * ```
 */

// Use dynamic require to avoid hard React dependency at import time
// eslint-disable-next-line @typescript-eslint/no-var-requires
const React = require("react");

const STORAGE_KEY = "convex-passkey-session";

// ─── Helper: base64url encode/decode ────────────────────────────

function base64urlToBuffer(base64url: string): ArrayBuffer {
  const base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = base64.length % 4;
  const padded = pad ? base64 + "=".repeat(4 - pad) : base64;
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function bufferToBase64url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const binary = String.fromCharCode(...bytes);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function hashToken(token: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(token);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ─── Types ──────────────────────────────────────────────────────

interface RegisterOptions {
  /** Convex mutation to call for generating registration challenge */
  generateChallenge: (args: { identifier: string; displayName?: string }) => Promise<{
    challenge: string;
    identifier: string;
    displayName?: string;
  }>;
  /** Convex mutation to call for verifying registration */
  verifyRegistration: (args: {
    identifier: string;
    credentialId: string;
    publicKey: string;
    challenge: string;
    counter: number;
    deviceName?: string;
    displayName?: string;
  }) => Promise<{ userId: string; credentialId: string }>;
  /** Relying party name (shown to user in browser dialog) */
  rpName?: string;
  /** Relying party ID (domain, defaults to current hostname) */
  rpId?: string;
}

interface LoginOptions {
  /** Convex mutation to call for generating authentication challenge */
  generateChallenge: (args: { identifier?: string }) => Promise<{
    challenge: string;
    allowCredentials: Array<{ credentialId: string; type: string }>;
  }>;
  /** Convex mutation to call for verifying authentication */
  verifyAuthentication: (args: {
    credentialId: string;
    challenge: string;
    counter: number;
  }) => Promise<{ sessionToken: string; userId: string; expiresAt: number }>;
  /** Relying party ID (domain, defaults to current hostname) */
  rpId?: string;
}

interface AuthOptions {
  /** Convex mutation to call for validating a session */
  validateSession: (args: { tokenHash: string }) => Promise<{
    valid: boolean;
    userId?: string;
    expiresAt?: number;
    reason?: string;
  }>;
  /** Convex mutation to call for invalidating a session (logout) */
  invalidateSession: (args: { tokenHash: string }) => Promise<boolean>;
  /** Custom localStorage key (default: "convex-passkey-session") */
  storageKey?: string;
}

// ─── usePasskeyRegister ─────────────────────────────────────────

/**
 * Hook for registering new passkeys.
 *
 * @example
 * ```tsx
 * const { register, isRegistering, error } = usePasskeyRegister({
 *   generateChallenge: async (args) => {
 *     return await myConvexMutation(args);
 *   },
 *   verifyRegistration: async (args) => {
 *     return await myConvexMutation(args);
 *   },
 *   rpName: "My App",
 * });
 *
 * await register("user@example.com", "John Doe");
 * ```
 */
export function usePasskeyRegister(options: RegisterOptions) {
  const [isRegistering, setIsRegistering] = React.useState(false);
  const [error, setError] = React.useState<Error | null>(null);

  const register = React.useCallback(
    async (identifier: string, displayName?: string) => {
      setIsRegistering(true);
      setError(null);

      try {
        // Step 1: Get challenge from server
        const challengeResult = await options.generateChallenge({
          identifier,
          displayName,
        });

        // Step 2: Call browser WebAuthn API
        const rpId = options.rpId ?? window.location.hostname;
        const rpName = options.rpName ?? window.location.hostname;

        const credential = (await navigator.credentials.create({
          publicKey: {
            challenge: base64urlToBuffer(challengeResult.challenge),
            rp: {
              name: rpName,
              id: rpId,
            },
            user: {
              id: new TextEncoder().encode(identifier),
              name: identifier,
              displayName: displayName ?? identifier,
            },
            pubKeyCredParams: [
              { alg: -7, type: "public-key" },   // ES256
              { alg: -257, type: "public-key" },  // RS256
            ],
            authenticatorSelection: {
              authenticatorAttachment: "platform",
              residentKey: "preferred",
              userVerification: "preferred",
            },
            timeout: 60000,
            attestation: "none",
          },
        })) as PublicKeyCredential | null;

        if (!credential) {
          throw new Error("Registration was cancelled");
        }

        const response = credential.response as AuthenticatorAttestationResponse;
        const credentialId = bufferToBase64url(credential.rawId);
        const publicKey = bufferToBase64url(response.getPublicKey()!);

        // Step 3: Send credential to server for verification
        const result = await options.verifyRegistration({
          identifier,
          credentialId,
          publicKey,
          challenge: challengeResult.challenge,
          counter: 0,
          displayName,
        });

        return result;
      } catch (err: any) {
        const error = err instanceof Error ? err : new Error(String(err));
        setError(error);
        throw error;
      } finally {
        setIsRegistering(false);
      }
    },
    [options]
  );

  return {
    /** Register a new passkey for the given identifier */
    register,
    /** Whether registration is in progress */
    isRegistering: isRegistering as boolean,
    /** Last error, if any */
    error: error as Error | null,
  };
}

// ─── usePasskeyLogin ────────────────────────────────────────────

/**
 * Hook for logging in with a passkey.
 *
 * @example
 * ```tsx
 * const { login, isLoggingIn, error } = usePasskeyLogin({
 *   generateChallenge: async (args) => {
 *     return await myConvexMutation(args);
 *   },
 *   verifyAuthentication: async (args) => {
 *     return await myConvexMutation(args);
 *   },
 * });
 *
 * await login("user@example.com");
 * ```
 */
export function usePasskeyLogin(options: LoginOptions) {
  const [isLoggingIn, setIsLoggingIn] = React.useState(false);
  const [error, setError] = React.useState<Error | null>(null);

  const login = React.useCallback(
    async (identifier?: string) => {
      setIsLoggingIn(true);
      setError(null);

      try {
        // Step 1: Get challenge from server
        const challengeResult = await options.generateChallenge({
          identifier,
        });

        // Step 2: Call browser WebAuthn API
        const rpId = options.rpId ?? window.location.hostname;

        const allowCredentials = challengeResult.allowCredentials.map((cred) => ({
          id: base64urlToBuffer(cred.credentialId),
          type: "public-key" as const,
        }));

        const credential = (await navigator.credentials.get({
          publicKey: {
            challenge: base64urlToBuffer(challengeResult.challenge),
            rpId,
            allowCredentials: allowCredentials.length > 0 ? allowCredentials : undefined,
            userVerification: "preferred",
            timeout: 60000,
          },
        })) as PublicKeyCredential | null;

        if (!credential) {
          throw new Error("Authentication was cancelled");
        }

        const response = credential.response as AuthenticatorAssertionResponse;
        const credentialId = bufferToBase64url(credential.rawId);

        // Extract counter from authenticator data
        const authData = new Uint8Array(response.authenticatorData);
        const counter = new DataView(authData.buffer).getUint32(33, false);

        // Step 3: Verify with server and get session token
        const result = await options.verifyAuthentication({
          credentialId,
          challenge: challengeResult.challenge,
          counter,
        });

        // Step 4: Store session token in localStorage
        localStorage.setItem(STORAGE_KEY, result.sessionToken);

        return result;
      } catch (err: any) {
        const error = err instanceof Error ? err : new Error(String(err));
        setError(error);
        throw error;
      } finally {
        setIsLoggingIn(false);
      }
    },
    [options]
  );

  return {
    /** Login with a passkey */
    login,
    /** Whether login is in progress */
    isLoggingIn: isLoggingIn as boolean,
    /** Last error, if any */
    error: error as Error | null,
  };
}

// ─── usePasskeyAuth ─────────────────────────────────────────────

/**
 * Hook for checking authentication state and logging out.
 *
 * @example
 * ```tsx
 * const { user, isAuthenticated, isLoading, logout } = usePasskeyAuth({
 *   validateSession: async (args) => {
 *     return await myConvexMutation(args);
 *   },
 *   invalidateSession: async (args) => {
 *     return await myConvexMutation(args);
 *   },
 * });
 * ```
 */
export function usePasskeyAuth(options: AuthOptions) {
  const storageKey = options.storageKey ?? STORAGE_KEY;
  const [user, setUser] = React.useState<{ userId: string; expiresAt?: number } | null>(null);
  const [isLoading, setIsLoading] = React.useState(true);

  React.useEffect(() => {
    let cancelled = false;

    async function checkSession() {
      const token = localStorage.getItem(storageKey);
      if (!token) {
        setUser(null);
        setIsLoading(false);
        return;
      }

      try {
        const tokenHash = await hashToken(token);
        const result = await options.validateSession({ tokenHash });

        if (!cancelled) {
          if (result.valid && result.userId) {
            setUser({ userId: result.userId, expiresAt: result.expiresAt });
          } else {
            // Session invalid, clear it
            localStorage.removeItem(storageKey);
            setUser(null);
          }
        }
      } catch {
        if (!cancelled) {
          localStorage.removeItem(storageKey);
          setUser(null);
        }
      } finally {
        if (!cancelled) {
          setIsLoading(false);
        }
      }
    }

    checkSession();

    return () => {
      cancelled = true;
    };
  }, [options, storageKey]);

  const logout = React.useCallback(async () => {
    const token = localStorage.getItem(storageKey);
    if (token) {
      try {
        const tokenHash = await hashToken(token);
        await options.invalidateSession({ tokenHash });
      } catch {
        // Best effort — always clear local state
      }
    }
    localStorage.removeItem(storageKey);
    setUser(null);
  }, [options, storageKey]);

  return {
    /** Current user info, or null if not authenticated */
    user: user as { userId: string; expiresAt?: number } | null,
    /** Whether the user is authenticated */
    isAuthenticated: user !== null,
    /** Whether session validation is in progress */
    isLoading: isLoading as boolean,
    /** Log out the current user */
    logout: logout as () => Promise<void>,
  };
}
