import { mutation, query } from "./_generated/server.js";
import { v } from "convex/values";

// ─── Crypto Helpers ─────────────────────────────────────────────

/**
 * Generate a cryptographically random challenge string (base64url).
 */
function generateChallenge(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64urlEncode(bytes);
}

/**
 * Generate a random session token.
 */
function generateSessionToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64urlEncode(bytes);
}

/**
 * Hash a string using SHA-256, returned as hex.
 */
async function hashString(input: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(input);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Base64url encode a Uint8Array.
 */
function base64urlEncode(bytes: Uint8Array): string {
  const binary = String.fromCharCode(...bytes);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ─── Constants ──────────────────────────────────────────────────

const CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const DEFAULT_SESSION_EXPIRY_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const DEFAULT_REFRESH_AFTER_MS = 24 * 60 * 60 * 1000; // 1 day

// ─── Registration Flow ──────────────────────────────────────────

/**
 * Generate a registration challenge for a new passkey.
 * Returns a random challenge that the browser will sign.
 */
export const generateRegistrationChallenge = mutation({
  args: {
    identifier: v.string(),
    displayName: v.optional(v.string()),
  },
  returns: v.object({
    challenge: v.string(),
    identifier: v.string(),
    displayName: v.optional(v.string()),
  }),
  handler: async (ctx, args) => {
    const challenge = generateChallenge();
    const now = Date.now();

    await ctx.db.insert("challenges", {
      challenge,
      type: "registration",
      identifier: args.identifier,
      expiresAt: now + CHALLENGE_TTL_MS,
    });

    return {
      challenge,
      identifier: args.identifier,
      displayName: args.displayName,
    };
  },
});

/**
 * Verify a registration response from the browser.
 * Creates the user (or gets existing) and stores the passkey credential.
 */
export const verifyRegistration = mutation({
  args: {
    identifier: v.string(),
    credentialId: v.string(),
    publicKey: v.string(),
    challenge: v.string(),
    counter: v.number(),
    deviceName: v.optional(v.string()),
    displayName: v.optional(v.string()),
  },
  returns: v.object({
    userId: v.string(),
    credentialId: v.string(),
  }),
  handler: async (ctx, args) => {
    const now = Date.now();

    // Verify challenge exists and is not expired
    const challengeRecord = await ctx.db
      .query("challenges")
      .withIndex("by_challenge", (q) => q.eq("challenge", args.challenge))
      .first();

    if (!challengeRecord) {
      throw new Error("Invalid or expired challenge");
    }

    if (challengeRecord.expiresAt < now) {
      await ctx.db.delete(challengeRecord._id);
      throw new Error("Challenge has expired");
    }

    if (challengeRecord.type !== "registration") {
      throw new Error("Challenge is not for registration");
    }

    if (challengeRecord.identifier !== args.identifier) {
      throw new Error("Challenge identifier mismatch");
    }

    // Delete the used challenge
    await ctx.db.delete(challengeRecord._id);

    // Check for duplicate credential ID
    const existingPasskey = await ctx.db
      .query("passkeys")
      .withIndex("by_credentialId", (q) => q.eq("credentialId", args.credentialId))
      .first();

    if (existingPasskey) {
      throw new Error("Credential already registered");
    }

    // Get or create the user
    let userRecord = await ctx.db
      .query("users")
      .withIndex("by_identifier", (q) => q.eq("identifier", args.identifier))
      .first();

    if (!userRecord) {
      const userId = await ctx.db.insert("users", {
        identifier: args.identifier,
        displayName: args.displayName,
        createdAt: now,
      });
      userRecord = (await ctx.db.get(userId))!;
    }

    const userId = userRecord._id as string;

    // Store the passkey credential
    await ctx.db.insert("passkeys", {
      userId,
      credentialId: args.credentialId,
      publicKey: args.publicKey,
      counter: args.counter,
      deviceName: args.deviceName,
      createdAt: now,
      lastUsedAt: now,
    });

    return {
      userId,
      credentialId: args.credentialId,
    };
  },
});

/**
 * Get or create a user by identifier.
 */
export const getOrCreateUser = mutation({
  args: {
    identifier: v.string(),
    displayName: v.optional(v.string()),
  },
  returns: v.object({
    userId: v.string(),
    identifier: v.string(),
    displayName: v.optional(v.string()),
    createdAt: v.number(),
    isNew: v.boolean(),
  }),
  handler: async (ctx, args) => {
    const existing = await ctx.db
      .query("users")
      .withIndex("by_identifier", (q) => q.eq("identifier", args.identifier))
      .first();

    if (existing) {
      return {
        userId: existing._id as string,
        identifier: existing.identifier,
        displayName: existing.displayName,
        createdAt: existing.createdAt,
        isNew: false,
      };
    }

    const now = Date.now();
    const userId = await ctx.db.insert("users", {
      identifier: args.identifier,
      displayName: args.displayName,
      createdAt: now,
    });

    return {
      userId: userId as string,
      identifier: args.identifier,
      displayName: args.displayName,
      createdAt: now,
      isNew: true,
    };
  },
});

// ─── Authentication Flow ────────────────────────────────────────

/**
 * Generate an authentication challenge.
 * If an identifier is provided, returns allowCredentials for that user.
 */
export const generateAuthenticationChallenge = mutation({
  args: {
    identifier: v.optional(v.string()),
  },
  returns: v.object({
    challenge: v.string(),
    allowCredentials: v.array(
      v.object({
        credentialId: v.string(),
        type: v.string(),
      })
    ),
  }),
  handler: async (ctx, args) => {
    const challenge = generateChallenge();
    const now = Date.now();

    await ctx.db.insert("challenges", {
      challenge,
      type: "authentication",
      identifier: args.identifier,
      expiresAt: now + CHALLENGE_TTL_MS,
    });

    // If identifier is provided, find their passkeys
    let allowCredentials: { credentialId: string; type: string }[] = [];

    if (args.identifier) {
      const user = await ctx.db
        .query("users")
        .withIndex("by_identifier", (q) => q.eq("identifier", args.identifier!))
        .first();

      if (user) {
        const passkeys = await ctx.db
          .query("passkeys")
          .withIndex("by_userId", (q) => q.eq("userId", user._id as string))
          .collect();

        allowCredentials = passkeys
          .filter((pk) => !pk.revokedAt)
          .map((pk) => ({
            credentialId: pk.credentialId,
            type: "public-key",
          }));
      }
    }

    return {
      challenge,
      allowCredentials,
    };
  },
});

/**
 * Verify an authentication response from the browser.
 * Creates a session and returns a session token.
 */
export const verifyAuthentication = mutation({
  args: {
    credentialId: v.string(),
    challenge: v.string(),
    counter: v.number(),
    sessionExpiryMs: v.optional(v.number()),
    refreshAfterMs: v.optional(v.number()),
  },
  returns: v.object({
    sessionToken: v.string(),
    userId: v.string(),
    expiresAt: v.number(),
  }),
  handler: async (ctx, args) => {
    const now = Date.now();

    // Verify challenge exists and is not expired
    const challengeRecord = await ctx.db
      .query("challenges")
      .withIndex("by_challenge", (q) => q.eq("challenge", args.challenge))
      .first();

    if (!challengeRecord) {
      throw new Error("Invalid or expired challenge");
    }

    if (challengeRecord.expiresAt < now) {
      await ctx.db.delete(challengeRecord._id);
      throw new Error("Challenge has expired");
    }

    if (challengeRecord.type !== "authentication") {
      throw new Error("Challenge is not for authentication");
    }

    // Delete the used challenge
    await ctx.db.delete(challengeRecord._id);

    // Find the passkey by credential ID
    const passkey = await ctx.db
      .query("passkeys")
      .withIndex("by_credentialId", (q) => q.eq("credentialId", args.credentialId))
      .first();

    if (!passkey) {
      throw new Error("Unknown credential");
    }

    if (passkey.revokedAt) {
      throw new Error("Passkey has been revoked");
    }

    // Verify counter is greater than stored (replay protection)
    if (args.counter <= passkey.counter && passkey.counter > 0) {
      throw new Error("Credential counter replay detected");
    }

    // Update passkey counter and last used
    await ctx.db.patch(passkey._id, {
      counter: args.counter,
      lastUsedAt: now,
    });

    // Create session
    const sessionToken = generateSessionToken();
    const tokenHash = await hashString(sessionToken);
    const expiryMs = args.sessionExpiryMs ?? DEFAULT_SESSION_EXPIRY_MS;
    const refreshMs = args.refreshAfterMs ?? DEFAULT_REFRESH_AFTER_MS;
    const expiresAt = now + expiryMs;

    await ctx.db.insert("sessions", {
      userId: passkey.userId,
      tokenHash,
      expiresAt,
      refreshAfter: now + refreshMs,
      createdAt: now,
      lastRefreshedAt: now,
    });

    return {
      sessionToken,
      userId: passkey.userId,
      expiresAt,
    };
  },
});

// ─── Session Management ─────────────────────────────────────────

/**
 * Validate a session token.
 * Returns the user ID if valid, refreshes if past refreshAfter threshold.
 */
export const validateSession = mutation({
  args: {
    tokenHash: v.string(),
  },
  returns: v.object({
    valid: v.boolean(),
    userId: v.optional(v.string()),
    expiresAt: v.optional(v.number()),
    reason: v.optional(
      v.union(
        v.literal("expired"),
        v.literal("revoked"),
        v.literal("invalid")
      )
    ),
  }),
  handler: async (ctx, args) => {
    const session = await ctx.db
      .query("sessions")
      .withIndex("by_tokenHash", (q) => q.eq("tokenHash", args.tokenHash))
      .first();

    if (!session) {
      return { valid: false, reason: "invalid" as const };
    }

    if (session.revokedAt) {
      return { valid: false, reason: "revoked" as const };
    }

    const now = Date.now();

    if (session.expiresAt < now) {
      return { valid: false, reason: "expired" as const };
    }

    // Auto-refresh if past refreshAfter
    if (now > session.refreshAfter) {
      const newRefreshAfter = now + DEFAULT_REFRESH_AFTER_MS;
      await ctx.db.patch(session._id, {
        lastRefreshedAt: now,
        refreshAfter: newRefreshAfter,
      });
    }

    return {
      valid: true,
      userId: session.userId,
      expiresAt: session.expiresAt,
    };
  },
});

/**
 * Invalidate a single session (logout).
 */
export const invalidateSession = mutation({
  args: {
    tokenHash: v.string(),
  },
  returns: v.boolean(),
  handler: async (ctx, args) => {
    const session = await ctx.db
      .query("sessions")
      .withIndex("by_tokenHash", (q) => q.eq("tokenHash", args.tokenHash))
      .first();

    if (!session) return false;

    await ctx.db.patch(session._id, { revokedAt: Date.now() });
    return true;
  },
});

/**
 * Invalidate all sessions for a user (force logout everywhere).
 */
export const invalidateAllSessions = mutation({
  args: {
    userId: v.string(),
  },
  returns: v.number(),
  handler: async (ctx, args) => {
    const sessions = await ctx.db
      .query("sessions")
      .withIndex("by_userId", (q) => q.eq("userId", args.userId))
      .collect();

    const now = Date.now();
    let count = 0;

    for (const session of sessions) {
      if (!session.revokedAt) {
        await ctx.db.patch(session._id, { revokedAt: now });
        count++;
      }
    }

    return count;
  },
});

/**
 * Delete expired sessions. Call from a cron job.
 */
export const cleanupExpiredSessions = mutation({
  args: {},
  returns: v.number(),
  handler: async (ctx) => {
    const now = Date.now();
    const sessions = await ctx.db
      .query("sessions")
      .withIndex("by_expiresAt")
      .collect();

    let deleted = 0;
    for (const session of sessions) {
      if (session.expiresAt < now || session.revokedAt) {
        await ctx.db.delete(session._id);
        deleted++;
      }
    }

    return deleted;
  },
});

/**
 * Delete expired challenges. Call from a cron job.
 */
export const cleanupExpiredChallenges = mutation({
  args: {},
  returns: v.number(),
  handler: async (ctx) => {
    const now = Date.now();
    const challenges = await ctx.db
      .query("challenges")
      .withIndex("by_expiresAt")
      .collect();

    let deleted = 0;
    for (const challenge of challenges) {
      if (challenge.expiresAt < now) {
        await ctx.db.delete(challenge._id);
        deleted++;
      }
    }

    return deleted;
  },
});

// ─── Passkey Management ─────────────────────────────────────────

/**
 * List all active passkeys for a user.
 */
export const listPasskeys = query({
  args: {
    userId: v.string(),
  },
  returns: v.array(
    v.object({
      credentialId: v.string(),
      deviceName: v.optional(v.string()),
      createdAt: v.number(),
      lastUsedAt: v.number(),
      revoked: v.boolean(),
    })
  ),
  handler: async (ctx, args) => {
    const passkeys = await ctx.db
      .query("passkeys")
      .withIndex("by_userId", (q) => q.eq("userId", args.userId))
      .collect();

    return passkeys.map((pk) => ({
      credentialId: pk.credentialId,
      deviceName: pk.deviceName,
      createdAt: pk.createdAt,
      lastUsedAt: pk.lastUsedAt,
      revoked: !!pk.revokedAt,
    }));
  },
});

/**
 * Revoke a specific passkey.
 */
export const revokePasskey = mutation({
  args: {
    credentialId: v.string(),
  },
  returns: v.boolean(),
  handler: async (ctx, args) => {
    const passkey = await ctx.db
      .query("passkeys")
      .withIndex("by_credentialId", (q) => q.eq("credentialId", args.credentialId))
      .first();

    if (!passkey) return false;

    if (passkey.revokedAt) return false;

    await ctx.db.patch(passkey._id, { revokedAt: Date.now() });
    return true;
  },
});

/**
 * Get user information by user ID.
 */
export const getUser = query({
  args: {
    userId: v.string(),
  },
  returns: v.union(
    v.object({
      userId: v.string(),
      identifier: v.string(),
      displayName: v.optional(v.string()),
      createdAt: v.number(),
    }),
    v.null()
  ),
  handler: async (ctx, args) => {
    const user = await ctx.db.get(args.userId as any);
    if (!user) return null;

    return {
      userId: user._id as string,
      identifier: user.identifier,
      displayName: user.displayName,
      createdAt: user.createdAt,
    };
  },
});

// ─── Signing Keys ───────────────────────────────────────────────

/**
 * Get the active signing key or create a new HMAC key pair.
 * Uses HMAC-SHA256 for JWT signing (works in Convex runtime).
 */
export const getOrCreateSigningKey = mutation({
  args: {},
  returns: v.object({
    privateKey: v.string(),
    publicKey: v.string(),
    algorithm: v.string(),
  }),
  handler: async (ctx) => {
    // Look for an active key
    const existing = await ctx.db.query("signingKeys").collect();
    const active = existing.find((k) => k.active);

    if (active) {
      return {
        privateKey: active.privateKey,
        publicKey: active.publicKey,
        algorithm: active.algorithm,
      };
    }

    // Generate a new HMAC secret (used as both "private" and "public" for symmetric signing)
    const secretBytes = new Uint8Array(64);
    crypto.getRandomValues(secretBytes);
    const secret = btoa(String.fromCharCode(...secretBytes));

    await ctx.db.insert("signingKeys", {
      publicKey: secret,
      privateKey: secret,
      algorithm: "HS256",
      createdAt: Date.now(),
      active: true,
    });

    return {
      privateKey: secret,
      publicKey: secret,
      algorithm: "HS256",
    };
  },
});

/**
 * Mint a JWT for a validated session.
 * The JWT is compatible with Convex's auth system (HS256 signed, standard claims).
 * The caller must provide a pre-validated userId (from validateSession).
 */
export const mintSessionJWT = mutation({
  args: {
    userId: v.string(),
    identifier: v.string(),
    issuer: v.string(),
    audience: v.optional(v.string()),
    expiresInMs: v.optional(v.number()),
  },
  returns: v.object({
    token: v.string(),
    expiresAt: v.number(),
  }),
  handler: async (ctx, args) => {
    const now = Date.now();
    const expiresInMs = args.expiresInMs ?? 60 * 60 * 1000; // 1 hour default
    const expiresAt = now + expiresInMs;

    // Get or create the signing key
    const existing = await ctx.db.query("signingKeys").collect();
    let signingKey = existing.find((k) => k.active);

    if (!signingKey) {
      const secretBytes = new Uint8Array(64);
      crypto.getRandomValues(secretBytes);
      const secret = btoa(String.fromCharCode(...secretBytes));
      const id = await ctx.db.insert("signingKeys", {
        publicKey: secret,
        privateKey: secret,
        algorithm: "HS256",
        createdAt: now,
        active: true,
      });
      signingKey = (await ctx.db.get(id))!;
    }

    // Build JWT header and payload
    const header = { alg: "HS256", typ: "JWT" };
    const payload = {
      sub: args.userId,
      iss: args.issuer,
      aud: args.audience ?? args.issuer,
      iat: Math.floor(now / 1000),
      exp: Math.floor(expiresAt / 1000),
      identifier: args.identifier,
    };

    const encodedHeader = base64urlEncodeString(JSON.stringify(header));
    const encodedPayload = base64urlEncodeString(JSON.stringify(payload));
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    // Sign with HMAC-SHA256
    const keyData = Uint8Array.from(atob(signingKey.privateKey), (c) => c.charCodeAt(0));
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyData,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const signatureBuffer = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(signingInput));
    const signature = base64urlEncode(new Uint8Array(signatureBuffer));

    const token = `${signingInput}.${signature}`;

    return { token, expiresAt };
  },
});

/**
 * Base64url-encode a string (for JWT segments).
 */
function base64urlEncodeString(str: string): string {
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Get the public key for JWT verification.
 */
export const getPublicKey = query({
  args: {},
  returns: v.union(
    v.object({
      publicKey: v.string(),
      algorithm: v.string(),
    }),
    v.null()
  ),
  handler: async (ctx) => {
    const existing = await ctx.db.query("signingKeys").collect();
    const active = existing.find((k) => k.active);

    if (!active) return null;

    return {
      publicKey: active.publicKey,
      algorithm: active.algorithm,
    };
  },
});
