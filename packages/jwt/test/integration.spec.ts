import { describe, it, expect } from "@jest/globals";
import {
  controller,
  GET,
  createApp,
  createModule,
  requireAuth,
  requireRoles,
  type Principal,
} from "@expressots/core";
import { createTestApp } from "@expressots/core/testing";
import {
  JWT_OPTIONS,
  JwtAuthenticator,
  JwtProvider,
  JwtError,
  type JwtConfig,
  type JwtIdentity,
} from "../src/index.js";

@controller("/api")
class Accounts {
  @GET("/public", { public: true })
  open(): string {
    return "open";
  }

  @GET("/me", { guards: [requireAuth<JwtIdentity>()] })
  me({ principal }: { principal: Principal<JwtIdentity> }): unknown {
    return {
      id: principal.details.id,
      permissions: principal.details.permissions,
      admin: principal.isInRole("admin"),
    };
  }

  @GET("/admin", { guards: [requireRoles("admin")] })
  admin(): string {
    return "ok";
  }
}

async function start(identity?: JwtConfig["identity"]) {
  const options: JwtConfig = {
    issuer: "issuer",
    audience: "api",
    algorithms: ["HS256"],
    signing: {
      algorithm: "HS256",
      key: { value: "test-only-secret-with-at-least-32-bytes!" },
    },
    rolesClaim: "groups",
    permissionsClaim: "grants",
    identity,
  };
  const app = createApp(
    [createModule([Accounts, { provide: JWT_OPTIONS, useValue: options }])],
    {
      authenticate: JwtAuthenticator,
      guards: [requireAuth()],
    },
  );
  const test = await createTestApp(app);
  const provider = test.app.get(JwtProvider);
  const get = (path: string, authorization?: string) => {
    const request = test.request.get("/api/" + path);
    if (authorization) request.set("authorization", authorization);
    return request.execute();
  };
  return { test, provider, get };
}

describe("v5 authentication", () => {
  it("leaves public routes alone and lets core challenge anonymous callers", async () => {
    const { test, get } = await start();
    for (const header of [
      undefined,
      "Basic abc",
      "Bearer nonsense",
      "Bearer x, Bearer y",
    ]) {
      expect((await get("public", header)).status).toBe(200);
      const response = await get("me", header);
      expect(response.status).toBe(401);
      expect(response.headers["www-authenticate"]).toBe("Bearer");
    }
    await test.cleanup();
  });
  it("lets core check roles and keeps simultaneous callers separate", async () => {
    const { test, provider, get } = await start();
    const admin =
      "bearer " +
      (await provider.signAccessToken("a", {
        groups: ["admin"],
        grants: ["write"],
      }));
    const user =
      "Bearer " + (await provider.signAccessToken("b", { groups: ["reader"] }));
    const [a, b] = await Promise.all([get("me", admin), get("me", user)]);
    expect(a.body).toEqual({ id: "a", permissions: ["write"], admin: true });
    expect(b.body).toEqual({ id: "b", permissions: [], admin: false });
    expect((await get("admin", admin)).status).toBe(200);
    expect((await get("admin", user)).status).toBe(403);
    await test.cleanup();
  });
  it("consults current account data and preserves application errors", async () => {
    let roles: Array<string> | undefined = ["admin"];
    const { test, provider, get } = await start(async ({ sub }) => {
      if (sub === "unavailable") throw new JwtError("JWT_UNAVAILABLE");
      return roles && { details: { id: sub }, roles };
    });
    const token =
      "Bearer " + (await provider.signAccessToken("a", { groups: ["admin"] }));
    expect((await get("admin", token)).status).toBe(200);
    roles = [];
    expect((await get("admin", token)).status).toBe(403);
    roles = undefined;
    expect((await get("admin", token)).status).toBe(401);
    expect(
      (
        await get(
          "admin",
          "Bearer " + (await provider.signAccessToken("unavailable")),
        )
      ).status,
    ).toBe(503);
    await test.cleanup();
  });
});
