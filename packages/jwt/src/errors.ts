import { AppError } from "@expressots/core";

const errors = {
  JWT_CONFIGURATION: [500, "JWT provider configuration is invalid"],
  JWT_UNAVAILABLE: [503, "JWT verification keys unavailable"],
  JWT_INVALID: [401, "Invalid or expired authentication token"],
  JWT_EXPIRED: [401, "Invalid or expired authentication token"],
  JWT_REPLAY: [401, "Invalid or expired authentication token"],
} as const;
export type JwtErrorCode = keyof typeof errors;

export class JwtError extends AppError {
  constructor(readonly jwtCode: JwtErrorCode) {
    const [status, message] = errors[jwtCode];
    super(message, status, { errorCode: jwtCode });
  }
}
