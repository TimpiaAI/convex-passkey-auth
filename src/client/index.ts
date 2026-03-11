import type { api } from "../component/_generated/api.js";

type ComponentApi = typeof api;

// Context types for running component functions from the app
interface RunMutationCtx {
  runMutation: <Args extends Record<string, any>, Returns>(
    ref: any,
    args: Args
  ) => Promise<Returns>;
}

interface RunQueryCtx {
  runQuery: <Args extends Record<string, any>, Returns>(
    ref: any,
    args: Args
  ) => Promise<Returns>;
}

// ─── Result Types ────────────────────────────────────────────────

export interface RegistrationChallengeResult {
  challenge: string;
  identifier: string;
  displayName?: string;
}

export interface RegistrationResult {
  userId: string;
  credentialId: string;
}

export interface AuthenticationChallengeResult {
  challenge: string;
  allowCredentials: Array<{
    credentialId: string;
    type: string;
  }>;
}

export interface AuthenticationResult {
  sessionToken: string;
  userId: string;
  expiresAt: number;
}

export interface SessionValidationResult {
  valid: boolean;
  userId?: string;
  expiresAt?: number;
  reason?: "expired" | "revoked" | "invalid";
}

export interface UserInfo {
  userId: string;
  identifier: string;
  displayName?: string;
  createdAt: number;
}

export interface PasskeyInfo {
  credentialId: string;
  deviceName?: string;
  createdAt: number;
  lastUsedAt: number;
  revoked: boolean;
}

export interface GetOrCreateUserResult {
  userId: string;
  identifier: string;
  displayName?: string;
  createdAt: number;
  isNew: boolean;
}

// ─── Options ─────────────────────────────────────────────────────

export interface PasskeyAuthOptions {
  /** Session expiration time in ms (default: 30 days) */
  sessionExpiryMs?: number;
  /** Time after which session should be refreshed in ms (default: 1 day) */
  refreshAfterMs?: number;
  /** WebAuthn relying party display name */
  rpName?: string;
  /** WebAuthn relying party ID (domain) */
  rpId?: string;
}

// ─── Main Client Class ──────────────────────────────────────────

/**
 * Server-side client for the Passkey Auth component.
 *
 * Usage in your Convex functions:
 * ```ts
 * import { PasskeyAuth } from "convex-passkey-auth";
 *
 * const passkeyAuth = new PasskeyAuth(components.passkeyAuth, {
 *   rpName: "My App",
 *   sessionExpiryMs: 7 * 24 * 60 * 60 * 1000, // 7 days
 * });
 * ```
 */
export class PasskeyAuth {
  public component: ComponentApi;
  private options: PasskeyAuthOptions;

  constructor(component: ComponentApi, options?: PasskeyAuthOptions) {
    this.component = component;
    this.options = options ?? {};
  }

  // ─── Registration Flow ────────────────────────────────────────

  /**
   * Generate registration options for the browser WebAuthn API.
   * Call this from a mutation, then pass the result to the client.
   */
  async generateRegistrationOptions(
    ctx: RunMutationCtx,
    args: { identifier: string; displayName?: string }
  ): Promise<RegistrationChallengeResult> {
    return await ctx.runMutation(
      this.component.public.generateRegistrationChallenge,
      {
        identifier: args.identifier,
        displayName: args.displayName,
      }
    );
  }

  /**
   * Verify a registration response from the browser.
   * Creates the user and stores the passkey credential.
   */
  async verifyRegistration(
    ctx: RunMutationCtx,
    args: {
      identifier: string;
      credentialId: string;
      publicKey: string;
      challenge: string;
      counter: number;
      deviceName?: string;
      displayName?: string;
    }
  ): Promise<RegistrationResult> {
    return await ctx.runMutation(
      this.component.public.verifyRegistration,
      args
    );
  }

  // ─── Authentication Flow ──────────────────────────────────────

  /**
   * Generate authentication options for the browser WebAuthn API.
   */
  async generateAuthenticationOptions(
    ctx: RunMutationCtx,
    args: { identifier?: string }
  ): Promise<AuthenticationChallengeResult> {
    return await ctx.runMutation(
      this.component.public.generateAuthenticationChallenge,
      { identifier: args.identifier }
    );
  }

  /**
   * Verify an authentication response and create a session.
   * Returns a session token the client should store.
   */
  async verifyAuthentication(
    ctx: RunMutationCtx,
    args: { credentialId: string; challenge: string; counter: number }
  ): Promise<AuthenticationResult> {
    return await ctx.runMutation(
      this.component.public.verifyAuthentication,
      {
        credentialId: args.credentialId,
        challenge: args.challenge,
        counter: args.counter,
        sessionExpiryMs: this.options.sessionExpiryMs,
        refreshAfterMs: this.options.refreshAfterMs,
      }
    );
  }

  // ─── Session Management ───────────────────────────────────────

  /**
   * Validate a session token. Returns user info if valid.
   * The tokenHash should be computed client-side (SHA-256 of the raw token).
   */
  async validateSession(
    ctx: RunMutationCtx,
    tokenHash: string
  ): Promise<SessionValidationResult> {
    return await ctx.runMutation(
      this.component.public.validateSession,
      { tokenHash }
    );
  }

  /**
   * Invalidate a single session (logout).
   */
  async logout(
    ctx: RunMutationCtx,
    tokenHash: string
  ): Promise<boolean> {
    return await ctx.runMutation(
      this.component.public.invalidateSession,
      { tokenHash }
    );
  }

  /**
   * Invalidate all sessions for a user (force logout everywhere).
   */
  async logoutAll(
    ctx: RunMutationCtx,
    userId: string
  ): Promise<number> {
    return await ctx.runMutation(
      this.component.public.invalidateAllSessions,
      { userId }
    );
  }

  // ─── User Management ─────────────────────────────────────────

  /**
   * Get or create a user by identifier.
   */
  async getOrCreateUser(
    ctx: RunMutationCtx,
    args: { identifier: string; displayName?: string }
  ): Promise<GetOrCreateUserResult> {
    return await ctx.runMutation(
      this.component.public.getOrCreateUser,
      args
    );
  }

  /**
   * Get user information by user ID.
   */
  async getUser(
    ctx: RunQueryCtx,
    userId: string
  ): Promise<UserInfo | null> {
    return await ctx.runQuery(
      this.component.public.getUser,
      { userId }
    );
  }

  // ─── Passkey Management ───────────────────────────────────────

  /**
   * List all passkeys for a user.
   */
  async listPasskeys(
    ctx: RunQueryCtx,
    userId: string
  ): Promise<PasskeyInfo[]> {
    return await ctx.runQuery(
      this.component.public.listPasskeys,
      { userId }
    );
  }

  /**
   * Revoke a specific passkey by credential ID.
   */
  async revokePasskey(
    ctx: RunMutationCtx,
    credentialId: string
  ): Promise<boolean> {
    return await ctx.runMutation(
      this.component.public.revokePasskey,
      { credentialId }
    );
  }

  // ─── Cleanup ──────────────────────────────────────────────────

  /**
   * Clean up expired sessions. Call from a cron job.
   */
  async cleanupExpiredSessions(ctx: RunMutationCtx): Promise<number> {
    return await ctx.runMutation(
      this.component.public.cleanupExpiredSessions,
      {}
    );
  }

  /**
   * Clean up expired challenges. Call from a cron job.
   */
  async cleanupExpiredChallenges(ctx: RunMutationCtx): Promise<number> {
    return await ctx.runMutation(
      this.component.public.cleanupExpiredChallenges,
      {}
    );
  }

  // ─── Signing Keys ────────────────────────────────────────────

  /**
   * Get or create the signing key for JWT verification.
   */
  async getOrCreateSigningKey(
    ctx: RunMutationCtx
  ): Promise<{ privateKey: string; publicKey: string; algorithm: string }> {
    return await ctx.runMutation(
      this.component.public.getOrCreateSigningKey,
      {}
    );
  }

  /**
   * Mint a JWT for a validated session, compatible with Convex's auth system.
   * Call after validateSession confirms the user is authenticated.
   */
  async mintSessionJWT(
    ctx: RunMutationCtx,
    args: {
      userId: string;
      identifier: string;
      issuer: string;
      audience?: string;
      expiresInMs?: number;
    }
  ): Promise<{ token: string; expiresAt: number }> {
    return await ctx.runMutation(
      this.component.public.mintSessionJWT,
      {
        userId: args.userId,
        identifier: args.identifier,
        issuer: args.issuer,
        audience: args.audience,
        expiresInMs: args.expiresInMs,
      }
    );
  }

  /**
   * Get the public key for JWT verification.
   */
  async getPublicKey(
    ctx: RunQueryCtx
  ): Promise<{ publicKey: string; algorithm: string } | null> {
    return await ctx.runQuery(
      this.component.public.getPublicKey,
      {}
    );
  }
}

// ─── Helper: Hash a session token client-side ────────────────────

/**
 * Hash a session token for server-side validation.
 * Use this in your Convex functions when receiving a raw session token.
 */
export async function hashSessionToken(token: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(token);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

export default PasskeyAuth;
