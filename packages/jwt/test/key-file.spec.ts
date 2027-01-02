import { expect, it, jest } from "@jest/globals";
import { generateKeyPairSync } from "node:crypto";
import * as fs from "node:fs/promises";

const readFile = jest.fn<() => Promise<string>>();
jest.unstable_mockModule("node:fs/promises", () => ({ ...fs, readFile }));
const { JwtProvider } = await import("../src/index.js");

it.each(["HS256", "ES256"] as const)(
  "uses one %s key snapshot even if the file changes",
  async (algorithm) => {
    const material = () =>
      algorithm === "HS256"
        ? "a".repeat(32)
        : generateKeyPairSync("ec", { namedCurve: "prime256v1" })
            .privateKey.export({ format: "pem", type: "pkcs8" })
            .toString();
    readFile
      .mockReset()
      .mockResolvedValueOnce(material())
      .mockResolvedValue(algorithm === "HS256" ? "b".repeat(32) : material());
    const p = new JwtProvider({
      issuer: "issuer",
      audience: "api",
      algorithms: [algorithm],
      signing: { algorithm, key: { file: "rotating.key" } },
    });
    await p.bootstrap();
    expect(readFile).toHaveBeenCalledTimes(1);
    await expect(
      p.verifyAccessToken(await p.signAccessToken("user")),
    ).resolves.toMatchObject({ sub: "user" });
  },
);
