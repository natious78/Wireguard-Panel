import { setTimeout as delay } from "node:timers/promises";

const retryableCodes = new Set([
  "ECONNREFUSED", "ECONNRESET", "EPIPE", "ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH", "EAI_AGAIN", "ENOTFOUND",
  "08001", "08003", "08006", "53300", "57P01", "57P02", "57P03"
]);

function isConnectionFailure(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if ("code" in error && typeof error.code === "string") return retryableCodes.has(error.code);
  if (error instanceof AggregateError) return error.errors.length > 0 && error.errors.every(isConnectionFailure);
  // pg sometimes wraps a closed socket or connection timeout without a code.
  return ["Connection terminated unexpectedly", "Connection terminated due to connection timeout",
    "Connection terminated", "timeout expired", "Client has encountered a connection error and is not queryable"].includes(error.message);
}

export async function runDatabaseStartup(task: () => Promise<void>) {
  const deadline = Date.now() + 90_000;
  let backoff = 1000;
  for (;;) {
    try { return await task(); }
    catch (error) {
      if (!isConnectionFailure(error) || Date.now() + backoff > deadline) throw error;
      process.stderr.write(`PostgreSQL unavailable during startup. Retrying in ${backoff / 1000}s.\n`);
      await delay(backoff);
      backoff = Math.min(backoff * 2, 5000);
    }
  }
}
