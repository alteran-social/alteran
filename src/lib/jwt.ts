import { decodeProtectedHeader } from "jose";
import type { Env } from "../env";
import { AuthTokenExpiredError } from "./auth-errors";
import { errorCode } from "./errors";
import {
  issueSessionTokens,
  verifyAccessToken,
  verifyRefreshToken,
} from "./session-tokens";

export type JwtClaims = {
  readonly sub: string; // DID
  readonly handle?: string;
  readonly scope?: string;
  readonly aud?: string;
  readonly jti?: string;
  readonly iss?: string;
  readonly iat?: number;
  readonly exp?: number;
  readonly t: "access" | "refresh";
};

export async function signJwt(
  environment: Env,
  claims: JwtClaims,
  kind: "access" | "refresh",
): Promise<string> {
  if (!claims.sub) {
    throw new Error("Cannot sign JWT without subject");
  }
  const { accessJwt, refreshJwt } = await issueSessionTokens(
    environment,
    claims.sub,
    {
      jti: kind === "refresh" ? claims.jti : undefined,
      accessJti: kind === "access" ? claims.jti : undefined,
      accessScope: kind === "access" ? claims.scope : undefined,
    },
  );
  return kind === "access" ? accessJwt : refreshJwt;
}

export async function verifyJwt(
  environment: Env,
  token: string,
): Promise<{ readonly valid: true; readonly payload: JwtClaims } | null> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }

  let headerType: unknown;
  try {
    headerType = decodeProtectedHeader(token).typ;
  } catch {
    return null;
  }

  if (headerType === "at+jwt") {
    let payload: Awaited<ReturnType<typeof verifyAccessToken>>;
    try {
      payload = await verifyAccessToken(environment, token);
    } catch (error) {
      if (isJwtExpiredError(error)) {
        throw new AuthTokenExpiredError();
      }
      return null;
    }
    if (!payload || typeof payload.sub !== "string" || payload.sub === "") {
      return null;
    }
    // Reject DPoP-bound OAuth access tokens presented on the Bearer path.
    if (hasConfirmationClaim(payload)) {
      return null;
    }
    return {
      valid: true,
      payload: toJwtClaims(payload, "access"),
    };
  }

  if (headerType === "refresh+jwt") {
    let verified: Awaited<ReturnType<typeof verifyRefreshToken>>;
    try {
      verified = await verifyRefreshToken(environment, token);
    } catch (error) {
      if (isJwtExpiredError(error)) {
        throw new AuthTokenExpiredError();
      }
      return null;
    }
    if (
      !verified ||
      typeof verified.payload.sub !== "string" ||
      verified.payload.sub === ""
    ) {
      return null;
    }
    return {
      valid: true,
      payload: toJwtClaims(verified.payload, "refresh"),
    };
  }

  return null;
}

function hasConfirmationClaim(payload: Record<string, unknown>): boolean {
  return "cnf" in payload && payload.cnf !== undefined && payload.cnf !== null;
}

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function optionalNumber(value: unknown): number | undefined {
  return typeof value === "number" ? value : undefined;
}

function toJwtClaims(
  payload: Record<string, unknown>,
  tokenKind: "access" | "refresh",
): JwtClaims {
  const handle = optionalString(payload.handle);
  return {
    sub: String(payload.sub),
    ...(handle !== undefined ? { handle } : {}),
    aud: optionalString(payload.aud),
    scope: optionalString(payload.scope),
    jti: optionalString(payload.jti),
    iss: optionalString(payload.iss),
    iat: optionalNumber(payload.iat),
    exp: optionalNumber(payload.exp),
    t: tokenKind,
  };
}

function isJwtExpiredError(error: unknown): boolean {
  return error instanceof AuthTokenExpiredError ||
    errorCode(error) === "ERR_JWT_EXPIRED";
}
