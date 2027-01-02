import { inject, type Identity } from "@expressots/core";
import type { JwtConfig } from "@expressots/jwt";
import { ENV } from "../env";
import { UserRepository, type User } from "../users/user.repository";

export type Account = Omit<User, "passwordHash">;

export function jwtOptions(): JwtConfig {
    const users = inject(UserRepository);
    return {
        issuer: "example-02",
        audience: "access",
        algorithms: ["HS256"],
        signing: { algorithm: "HS256", key: { value: inject(ENV).JWT_SECRET } },
        accessTtlSeconds: 900,
        // Read current roles on every guarded request, even with an older token.
        identity({ sub }): Identity<Account> | undefined {
            const user = users.findById(sub);
            if (!user) return undefined;
            const { id, email, roles, permissions } = user;
            return { details: { id, email, roles, permissions }, roles };
        },
    };
}
