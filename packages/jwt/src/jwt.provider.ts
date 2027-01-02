import { createPublicKey, randomUUID } from "node:crypto";
import {
  inject,
  provideSingleton,
  token,
  type Bootstrap,
  type Shutdown,
} from "@expressots/core";
import type { JWTVerifyGetKey, JWTPayload } from "jose" with {
  "resolution-mode": "import",
};
import { configuration, loadKey, RESERVED, validate } from "./config.js";
import { JwtError } from "./errors.js";
import type {
  JwtConfig,
  JwtAlgorithm,
  VerifiedClaims,
  RefreshClaims,
  RefreshRecord,
  RefreshStore,
  TokenPair,
} from "./types.js";

type LoadedKey = CryptoKey | Uint8Array;

export const JWT_OPTIONS = token<JwtConfig>("JWT_OPTIONS");
const tokenTypes = { access: "at+jwt", refresh: "rt+jwt" } as const;
const MAX_TOKEN_LENGTH = 65536;

@provideSingleton()
export class JwtProvider implements Bootstrap, Shutdown {
  private config?: JwtConfig;
  private state: "new" | "starting" | "ready" | "stopped" = "new";
  private initialization?: Promise<void>;
  private signingKey?: LoadedKey;
  private verification: Array<{
    algorithm: JwtAlgorithm;
    kid?: string;
    key: LoadedKey;
  }> = [];
  private remote?: JWTVerifyGetKey;

  constructor(input: JwtConfig = inject(JWT_OPTIONS)) {
    try {
      const config = configuration(input);
      if (validate(config).length) throw new JwtError("JWT_CONFIGURATION");
      // Snapshot nested configuration; the store and clock remain application-owned.
      this.config = {
        ...config,
        algorithms: [...(config.algorithms ?? [])],
        signing: config.signing ? structuredClone(config.signing) : undefined,
        verificationKeys: config.verificationKeys
          ? structuredClone(config.verificationKeys)
          : undefined,
        jwks: config.jwks ? { ...config.jwks } : undefined,
      };
    } catch {
      throw new JwtError("JWT_CONFIGURATION");
    }
  }
  async bootstrap(): Promise<void> {
    if (this.state === "ready") return;
    if (this.state === "stopped") throw new JwtError("JWT_CONFIGURATION");
    if (this.initialization) return this.initialization;
    this.state = "starting";
    this.initialization = this.initialize()
      .catch(() => {
        if (this.state === "starting") this.state = "new";
        throw new JwtError("JWT_CONFIGURATION");
      })
      .finally(() => {
        this.initialization = undefined;
      });
    return this.initialization;
  }
  private async initialize(): Promise<void> {
    const config = this.settings();
    const jose = await import("jose");
    let signingKey: LoadedKey | undefined;
    const verification: typeof this.verification = [];
    if (config.signing) {
      const { key, algorithm } = config.signing;
      const material = await loadKey(key, algorithm, true);
      signingKey =
        typeof material === "string"
          ? await jose.importPKCS8(material, algorithm)
          : material;
      // Derive local verification from the same snapshot even during file rotation.
      if (!config.verificationKeys && !config.jwks)
        verification.push({
          ...config.signing,
          key:
            typeof material === "string"
              ? await jose.importSPKI(
                  createPublicKey(material)
                    .export({ type: "spki", format: "pem" })
                    .toString(),
                  algorithm,
                )
              : material,
        });
    }
    for (const key of config.verificationKeys ?? []) {
      const material = await loadKey(key.key, key.algorithm, false);
      verification.push({
        ...key,
        key:
          typeof material === "string"
            ? await jose.importSPKI(material, key.algorithm)
            : material,
      });
    }
    const remote = config.jwks
      ? jose.createRemoteJWKSet(new URL(config.jwks.url), {
          timeoutDuration: config.jwks.timeoutMs ?? 2000,
          cacheMaxAge: config.jwks.cacheMaxAgeMs ?? 600000,
          cooldownDuration: config.jwks.cooldownMs ?? 30000,
        })
      : undefined;
    if (this.state === "stopped") return;
    this.signingKey = signingKey;
    this.verification = verification;
    this.remote = remote;
    this.state = "ready";
  }
  async shutdown(): Promise<void> {
    this.state = "stopped";
    await this.initialization?.catch(() => undefined);
    this.signingKey = undefined;
    this.verification = [];
    this.remote = undefined;
    this.config = undefined;
  }
  private settings(): JwtConfig {
    if (!this.config) throw new JwtError("JWT_CONFIGURATION");
    return this.config;
  }
  private ready(): JwtConfig {
    if (this.state !== "ready") throw new JwtError("JWT_CONFIGURATION");
    return this.settings();
  }
  private now(): number {
    const n = Math.floor((this.settings().clock ?? Date.now)() / 1000);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new JwtError("JWT_CONFIGURATION");
    return n;
  }
  private custom(claims: Record<string, unknown>): Record<string, unknown> {
    if (
      !claims ||
      Object.getPrototypeOf(claims) !== Object.prototype ||
      Object.keys(claims).some((k) => RESERVED.has(k))
    )
      throw new JwtError("JWT_INVALID");
    try {
      // JSON-only input; reject values that JSON would silently change or discard.
      const json = JSON.stringify(claims, (_key, value: unknown) => {
        if (
          value === undefined ||
          typeof value === "function" ||
          typeof value === "symbol" ||
          typeof value === "bigint" ||
          (typeof value === "number" && !Number.isFinite(value))
        )
          throw new JwtError("JWT_INVALID");
        return value;
      });
      const copy = JSON.parse(json) as Record<string, unknown>;
      this.authorizationClaims(copy);
      return copy;
    } catch {
      throw new JwtError("JWT_INVALID");
    }
  }
  authorizationClaims(claims: JWTPayload): {
    roles: Array<string>;
    permissions: Array<string>;
  } {
    const config = this.ready();
    const list = (name: string): Array<string> => {
      if (!Object.prototype.hasOwnProperty.call(claims, name)) return [];
      const value = claims[name];
      if (value === undefined) return [];
      if (
        !Array.isArray(value) ||
        value.some((v) => typeof v !== "string" || !v.trim())
      )
        throw new JwtError("JWT_INVALID");
      return [...new Set(value)] as Array<string>;
    };
    return {
      roles: list(config.rolesClaim ?? "roles"),
      permissions: list(config.permissionsClaim ?? "permissions"),
    };
  }
  private async sign(
    subject: string,
    custom: Record<string, unknown>,
    purpose: "access" | "refresh",
    expiry: number,
    extra: JWTPayload = {},
  ): Promise<string> {
    const config = this.ready();
    if (typeof subject !== "string" || !subject.trim())
      throw new JwtError("JWT_INVALID");
    if (!config.signing || !this.signingKey)
      throw new JwtError("JWT_CONFIGURATION");
    const { SignJWT } = await import("jose");
    const token = await new SignJWT({ ...custom, ...extra, token_use: purpose })
      .setProtectedHeader({
        alg: config.signing.algorithm,
        typ: tokenTypes[purpose],
        ...(config.signing.kid ? { kid: config.signing.kid } : {}),
      })
      .setSubject(subject)
      .setIssuer(config.issuer)
      .setAudience(config.audience)
      .setIssuedAt(this.now())
      .setExpirationTime(expiry)
      .sign(this.signingKey);
    if (token.length > MAX_TOKEN_LENGTH) throw new JwtError("JWT_INVALID");
    return token;
  }
  async signAccessToken(
    subject: string,
    claims: Record<string, unknown> = {},
  ): Promise<string> {
    const config = this.ready();
    return this.sign(
      subject,
      this.custom(claims),
      "access",
      this.now() + (config.accessTtlSeconds as number),
    );
  }
  private async verify(
    token: string,
    purpose: "access" | "refresh",
    allowExpiredForReplay = false,
  ): Promise<VerifiedClaims> {
    const config = this.ready();
    if (typeof token !== "string" || token.length > MAX_TOKEN_LENGTH)
      throw new JwtError("JWT_INVALID");
    const { jwtVerify, errors } = await import("jose");
    const resolver: JWTVerifyGetKey = async (header, jwt) => {
      // Check the protected type here too for the expired-token replay path.
      if (
        header.typ !== tokenTypes[purpose] ||
        !config.algorithms.includes(header.alg as JwtAlgorithm)
      )
        throw new JwtError("JWT_INVALID");
      if (this.remote) {
        if (typeof header.kid !== "string" || !header.kid)
          throw new JwtError("JWT_INVALID");
        try {
          return await this.remote(header, jwt);
        } catch (error) {
          if (error instanceof errors.JWKSNoMatchingKey)
            throw new JwtError("JWT_INVALID");
          throw new JwtError("JWT_UNAVAILABLE");
        }
      }
      const keys = this.verification.filter(
        (k) => k.algorithm === header.alg && k.kid === header.kid,
      );
      if (keys.length !== 1) throw new JwtError("JWT_INVALID");
      return keys[0].key;
    };
    try {
      let payload: JWTPayload;
      try {
        ({ payload } = await jwtVerify(token, resolver, {
          algorithms: config.algorithms,
          issuer: config.issuer,
          audience: config.audience,
          requiredClaims: ["exp", "sub", "token_use"],
          clockTolerance: config.clockToleranceSeconds,
          currentDate: new Date(this.now() * 1000),
        }));
      } catch (error) {
        // jwtVerify authenticates before reporting expiry. This private path
        // permits only a replay lookup, never authentication or token issuance.
        if (
          !allowExpiredForReplay ||
          purpose !== "refresh" ||
          !(error instanceof errors.JWTExpired) ||
          error.claim !== "exp"
        )
          throw error;
        payload = error.payload;
      }
      if (
        typeof payload.sub !== "string" ||
        !payload.sub.trim() ||
        payload.token_use !== purpose ||
        payload.iss !== config.issuer ||
        typeof payload.exp !== "number" ||
        !(typeof payload.aud === "string"
          ? payload.aud === config.audience
          : Array.isArray(payload.aud) && payload.aud.includes(config.audience))
      )
        throw new JwtError("JWT_INVALID");
      for (const name of ["exp", "nbf", "iat"] as const)
        if (
          payload[name] !== undefined &&
          (!Number.isSafeInteger(payload[name]) ||
            (payload[name] as number) < 0)
        )
          throw new JwtError("JWT_INVALID");
      // An expiration error may precede other claim validation in JOSE.
      if (
        payload.nbf !== undefined &&
        payload.nbf > this.now() + (config.clockToleranceSeconds ?? 0)
      )
        throw new JwtError("JWT_INVALID");
      if (
        payload.jti !== undefined &&
        (typeof payload.jti !== "string" || !payload.jti.trim())
      )
        throw new JwtError("JWT_INVALID");
      if (
        !(typeof payload.aud === "string" && payload.aud.trim()) &&
        !(
          Array.isArray(payload.aud) &&
          payload.aud.length > 0 &&
          payload.aud.every((a) => typeof a === "string" && a.trim())
        )
      )
        throw new JwtError("JWT_INVALID");
      this.authorizationClaims(payload);
      return payload as VerifiedClaims;
    } catch (error) {
      if (error instanceof errors.JWTExpired) throw new JwtError("JWT_EXPIRED");
      if (
        error instanceof errors.JWTClaimValidationFailed ||
        error instanceof errors.JWTInvalid ||
        error instanceof errors.JWSInvalid ||
        error instanceof errors.JWSSignatureVerificationFailed ||
        error instanceof errors.JOSEAlgNotAllowed ||
        error instanceof errors.JOSENotSupported
      )
        throw new JwtError("JWT_INVALID");
      throw error;
    }
  }
  verifyAccessToken(token: string): Promise<VerifiedClaims> {
    return this.verify(token, "access");
  }
  async verifyRefreshToken(token: string): Promise<RefreshClaims> {
    return this.refreshClaims(token);
  }
  private async refreshClaims(
    token: string,
    allowExpiredForReplay = false,
  ): Promise<RefreshClaims> {
    const payload = await this.verify(token, "refresh", allowExpiredForReplay);
    if (
      typeof payload.jti !== "string" ||
      !payload.jti.trim() ||
      typeof payload.family !== "string" ||
      !payload.family.trim() ||
      !Number.isSafeInteger(payload.session_exp) ||
      (payload.session_exp as number) <= this.now() ||
      payload.exp > (payload.session_exp as number)
    )
      throw new JwtError("JWT_INVALID");
    return payload as RefreshClaims;
  }
  private store(): RefreshStore {
    const store = this.ready().refreshStore;
    if (!store) throw new JwtError("JWT_CONFIGURATION");
    return store;
  }
  private record(payload: RefreshClaims): RefreshRecord {
    const claims = Object.fromEntries(
      Object.entries(payload).filter(([k]) => !RESERVED.has(k)),
    );
    return {
      id: payload.jti,
      family: payload.family,
      subject: payload.sub,
      expiresAt: payload.exp,
      sessionExpiresAt: payload.session_exp,
      claims,
    };
  }
  private async pair(record: RefreshRecord): Promise<TokenPair> {
    return {
      accessToken: await this.sign(
        record.subject,
        record.claims,
        "access",
        Math.min(
          this.now() + (this.ready().accessTtlSeconds as number),
          record.sessionExpiresAt,
        ),
      ),
      refreshToken: await this.sign(
        record.subject,
        record.claims,
        "refresh",
        record.expiresAt,
        {
          jti: record.id,
          family: record.family,
          session_exp: record.sessionExpiresAt,
        },
      ),
    };
  }
  async issueTokens(
    subject: string,
    claims: Record<string, unknown> = {},
  ): Promise<TokenPair> {
    const config = this.ready();
    const store = this.store();
    const now = this.now();
    const record: RefreshRecord = {
      id: randomUUID(),
      family: randomUUID(),
      subject,
      expiresAt:
        now +
        Math.min(
          config.refreshTtlSeconds as number,
          config.sessionTtlSeconds as number,
        ),
      sessionExpiresAt: now + (config.sessionTtlSeconds as number),
      claims: this.custom(claims),
    };
    const pair = await this.pair(record);
    await store.create(record, now);
    return pair;
  }
  /** Reissues the original custom claims until the absolute session expiry.
   * Use an identity lookup for roles or permissions that can change sooner.
   */
  async rotateRefreshToken(token: string): Promise<TokenPair> {
    const previous = this.record(await this.refreshClaims(token, true));
    const config = this.ready();
    const now = this.now();
    if (previous.expiresAt <= now) {
      // Stores check consumed state before individual expiry. Passing the same
      // record cannot insert a successor; expired active records remain invalid.
      const result = await this.store().consume(previous, previous, now);
      throw new JwtError(result === "replay" ? "JWT_REPLAY" : "JWT_EXPIRED");
    }
    const successor: RefreshRecord = {
      ...previous,
      id: randomUUID(),
      expiresAt: Math.min(
        now + (config.refreshTtlSeconds as number),
        previous.sessionExpiresAt,
      ),
    };
    const pair = await this.pair(successor);
    const result = await this.store().consume(previous, successor, now);
    if (result !== "rotated")
      throw new JwtError(result === "replay" ? "JWT_REPLAY" : "JWT_INVALID");
    return pair;
  }
  async revokeRefreshSession(token: string): Promise<void> {
    const claims = await this.verifyRefreshToken(token);
    await this.store().revokeFamily(claims.family, this.now());
  }
}
