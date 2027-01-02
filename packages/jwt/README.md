# @expressots/jwt

Sign and verify access tokens, authenticate Bearer requests, and rotate refresh tokens with [jose](https://github.com/panva/jose) and ExpressoTS 5. This package targets Node 22 or newer. It ships CommonJS and ESM entry points with declarations.

**Private pending review.** To try it before publication, use the local tarballs as described in [example 02](../../examples/02-jwt-authentication/README.md). The example issues an access token only and looks up the current account for every guarded request.

## Connect it to an application

Have the application read its secret with `defineEnv()`. Give each deployment a different high-entropy secret, for example with `openssl rand -base64 48`. The package reads only the options you supply.

```ts
import {
  createApp,
  createModule,
  defineEnv,
  requireAuth,
} from "@expressots/core";
import { JWT_OPTIONS, JwtAuthenticator, type JwtConfig } from "@expressots/jwt";
import { z } from "zod";

const env = defineEnv(z.object({ JWT_SECRET: z.string().min(32) }));
const options: JwtConfig = {
  issuer: "https://auth.example.com",
  audience: "example-api",
  algorithms: ["HS256"],
  signing: { algorithm: "HS256", key: { value: env.JWT_SECRET } },
};

const root = createModule([
  { provide: JWT_OPTIONS, useValue: options },
  // Your controllers go here.
]);
export const app = createApp([root], {
  authenticate: JwtAuthenticator,
  guards: [requireAuth()],
});
```

In a controller or provider, use `private readonly jwt = inject(JwtProvider)` from core and this package respectively. After checking the password in a public login route, return `{ accessToken: await this.jwt.signAccessToken(user.id) }`. Pass only trusted, JSON-serializable custom claims as the optional second argument. Issuer, audience, subject, expiry, token purpose and session fields are reserved.

On guarded routes `JwtAuthenticator` reads `Authorization: Bearer <token>`. A missing or non-Bearer header, invalid token or expired token yields no caller. Core supplies the Bearer challenge and 401 for `requireAuth()`, and 403 for a caller missing a role under `requireRoles("admin")`. A public route bypasses authentication.

By default `principal.details` contains the verified claims, `id` from `sub`, and the mapped `roles` and `permissions` arrays. Map different claim names with `rolesClaim` and `permissionsClaim`. Use `requireAuth<JwtIdentity>()` to type the principal on a route.

For current account data, give `JwtConfig` an `identity(claims)` function. Return `{ details, roles }` from your repository or `undefined` for an unknown or disabled account. The function may be async. Throw on lookup failure so the outage remains a server error. For injected dependencies bind `{ provide: JWT_OPTIONS, useFactory: jwtOptions, scope: "application" }`, as in [the example](../../examples/02-jwt-authentication/src/auth/jwt.options.ts).

The application starts and stops the provider. For standalone use, create `new JwtProvider(options)`, await `bootstrap()` before issuing or verifying tokens and await `shutdown()` when done. Options are captured at construction. File and key import errors fail startup without disclosing key material.

## Verification

| Token   | Protected `typ` | Required `token_use` | Method                      |
| ------- | --------------- | -------------------- | --------------------------- |
| Access  | `at+jwt`        | `access`             | `verifyAccessToken(token)`  |
| Refresh | `rt+jwt`        | `refresh`            | `verifyRefreshToken(token)` |

Both require a signature, the configured issuer and audience, a nonempty subject and an expiry. The two type strings are exact, including on tokens from other issuers. The default clock tolerance is zero, configurable up to 60 seconds. The optional clock returns epoch milliseconds.

- **HS256** accepts a UTF-8 secret of at least 32 bytes. PEM keys are refused.
- **RS256 and ES256** use RSA of at least 2048 bits and P-256 respectively. Supply PEM as `key: { value }` or `key: { file }`. With just a signing key, the provider derives the verification key. For verification alone supply `verificationKeys` with entries such as `{ algorithm: "RS256", kid: "key-1", key: { file: "./public.pem" } }`. Each algorithm and key identifier pair must be unique and match the token exactly.
- When signing with remote verification, set a nonempty `signing.kid` matching the public key published in the JWKS.
- Issued and received tokens are limited to 65,536 characters. Oversized pairs fail before session creation or rotation.
- **Remote keys** require an asymmetric allowlist, a token `kid` and a trusted `jwks: { url: "https://issuer.example.com/.well-known/jwks.json" }` instead of static verification keys. The token cannot select the URL. HTTP is available only for loopback tests with `allowLocalHttp: true`. Defaults for `timeoutMs`, `cacheMaxAgeMs` and `cooldownMs` are 2000, 600000 and 30000. Unknown keys fail authentication. A failed fetch or invalid key set raises `JWT_UNAVAILABLE` (503).

## Optional refresh sessions

Supply `refreshStore` in the options to use `issueTokens(subject, claims)`, `rotateRefreshToken(refreshToken)` and `revokeRefreshSession(refreshToken)`. Issue and rotate return an access token and a refresh token. Replace the refresh token after every successful rotation. Rotation consumes the old identifier atomically. Reuse revokes the whole family, including the winner of a concurrent rotation. A consumed token remains replay evidence until the absolute session expiry, even after its own expiry.

**Roles, permissions and other custom claims are a login snapshot.** Rotation copies them until the absolute session expires, by default 30 days. For immediate changes, omit authorization claims from tokens and look them up with `identity` on each guarded request. Revoking a refresh family leaves issued access tokens valid until expiry.

The defaults for `accessTtlSeconds`, `refreshTtlSeconds` and `sessionTtlSeconds` are 900, 604800 and 2592000. Each is a positive integer of at most one year. Rotation cannot extend the session deadline.

`MemoryRefreshStore` is a single-process example. It loses all sessions on restart. In production use a shared implementation of [`RefreshStore`](./src/types.ts) with atomic consumption, successor insertion and replay revocation, and retain consumed identifiers until the session deadline. The application owns the store connection. Protect token endpoints with rate limits and keep tokens out of logs.
