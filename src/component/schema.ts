import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

export default defineSchema({
  // Users identified by a stable identifier (email, username, etc.)
  users: defineTable({
    identifier: v.string(),
    displayName: v.optional(v.string()),
    createdAt: v.number(),
  }).index("by_identifier", ["identifier"]),

  // WebAuthn passkey credentials
  passkeys: defineTable({
    userId: v.string(),
    // Base64url-encoded credential ID from WebAuthn
    credentialId: v.string(),
    // Base64-encoded public key from WebAuthn
    publicKey: v.string(),
    // Signature counter for replay protection
    counter: v.number(),
    // Optional device label
    deviceName: v.optional(v.string()),
    createdAt: v.number(),
    lastUsedAt: v.number(),
    // Null = active, timestamp = revoked at that time
    revokedAt: v.optional(v.number()),
  })
    .index("by_userId", ["userId"])
    .index("by_credentialId", ["credentialId"]),

  // Temporary WebAuthn challenges (short-lived)
  challenges: defineTable({
    challenge: v.string(),
    type: v.union(v.literal("registration"), v.literal("authentication")),
    identifier: v.optional(v.string()),
    expiresAt: v.number(),
  })
    .index("by_challenge", ["challenge"])
    .index("by_expiresAt", ["expiresAt"]),

  // Active sessions with hashed tokens
  sessions: defineTable({
    userId: v.string(),
    tokenHash: v.string(),
    expiresAt: v.number(),
    refreshAfter: v.number(),
    createdAt: v.number(),
    lastRefreshedAt: v.number(),
    revokedAt: v.optional(v.number()),
  })
    .index("by_userId", ["userId"])
    .index("by_tokenHash", ["tokenHash"])
    .index("by_expiresAt", ["expiresAt"]),

  // RSA signing keys for self-minted JWTs
  signingKeys: defineTable({
    publicKey: v.string(),
    privateKey: v.string(),
    algorithm: v.string(),
    createdAt: v.number(),
    active: v.boolean(),
  }),
});
