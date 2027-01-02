import {
  inject,
  provideSingleton,
  type Authenticator,
  type Identity,
} from "@expressots/core";
import { JwtProvider, JWT_OPTIONS } from "./jwt.provider.js";
import { JwtError } from "./errors.js";
import type { VerifiedClaims } from "./types.js";

/** With no application lookup, use the signed claims for this access token. */
export interface JwtIdentity extends VerifiedClaims {
  id: string;
  roles: Array<string>;
  permissions: Array<string>;
}

@provideSingleton()
export class JwtAuthenticator implements Authenticator {
  private readonly provider = inject(JwtProvider);
  private readonly identity = inject(JWT_OPTIONS).identity;

  async authenticate(request: Request): Promise<Identity | undefined> {
    const header = request.headers.get("authorization");
    const token = header && /^Bearer +([^\s,]+)$/i.exec(header)?.[1];
    if (!token) return undefined;
    let claims: VerifiedClaims;
    try {
      claims = await this.provider.verifyAccessToken(token);
    } catch (error) {
      if (
        error instanceof JwtError &&
        (error.jwtCode === "JWT_INVALID" || error.jwtCode === "JWT_EXPIRED")
      )
        return undefined;
      throw error;
    }
    if (this.identity) return this.identity(claims);
    const details: JwtIdentity = {
      ...claims,
      id: claims.sub,
      ...this.provider.authorizationClaims(claims),
    };
    return { details, roles: details.roles };
  }
}
