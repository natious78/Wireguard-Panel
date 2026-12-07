import { afterEach, expect, it, vi } from "vitest";
import { setTimeout as delay } from "node:timers/promises";
import { runDatabaseStartup } from "../scripts/database-startup";

vi.mock("node:timers/promises", async original => ({
  ...await original<typeof import("node:timers/promises")>(), setTimeout: vi.fn()
}));
afterEach(() => { vi.restoreAllMocks(); vi.clearAllMocks(); });

it("retries a temporary PostgreSQL shutdown and keeps raw diagnostics out of startup logs", async () => {
  const task = vi.fn().mockRejectedValueOnce(Object.assign(new Error("synthetic-secret"), {code:"57P03"})).mockResolvedValue(undefined);
  const log = vi.spyOn(process.stderr, "write").mockReturnValue(true);
  await runDatabaseStartup(task);
  expect(task).toHaveBeenCalledTimes(2);
  expect(delay).toHaveBeenCalledWith(1000);
  expect(log.mock.calls.flat().join(" ")).not.toContain("synthetic-secret");
});

it.each(["28P01", "3D000", "42501", "42601", "23505"])("immediately surfaces a permanent PostgreSQL error %s", async code => {
  const error = Object.assign(new Error("Permanent error"), {code});
  const task = vi.fn().mockRejectedValue(error);
  await expect(runDatabaseStartup(task)).rejects.toBe(error);
  expect(task).toHaveBeenCalledTimes(1);
  expect(delay).not.toHaveBeenCalled();
});

it("ends startup retries within the 90-second wait budget", async () => {
  let time = 0;
  vi.spyOn(Date, "now").mockImplementation(() => time);
  vi.mocked(delay<void>).mockImplementation(async (ms = 0) => { time += ms; });
  vi.spyOn(process.stderr, "write").mockReturnValue(true);
  const error = Object.assign(new Error("connection refused"), {code:"ECONNREFUSED"});
  const task = vi.fn().mockRejectedValue(error);
  await expect(runDatabaseStartup(task)).rejects.toBe(error);
  expect(time).toBeGreaterThan(80_000);
  expect(time).toBeLessThanOrEqual(90_000);
});
