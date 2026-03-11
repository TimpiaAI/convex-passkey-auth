/* eslint-disable */
/**
 * Generated API types for the component.
 *
 * THIS CODE IS AUTOMATICALLY GENERATED.
 *
 * To regenerate, run `npx convex dev`.
 * @module
 */

import type { AnyApi } from "convex/server";

/**
 * A type describing the component's public API.
 */
export const api: {
  public: {
    generateRegistrationChallenge: any;
    verifyRegistration: any;
    getOrCreateUser: any;
    generateAuthenticationChallenge: any;
    verifyAuthentication: any;
    validateSession: any;
    invalidateSession: any;
    invalidateAllSessions: any;
    cleanupExpiredSessions: any;
    cleanupExpiredChallenges: any;
    listPasskeys: any;
    revokePasskey: any;
    getUser: any;
    getOrCreateSigningKey: any;
    mintSessionJWT: any;
    getPublicKey: any;
  };
} = null as any;

export const internal: any = null as any;
