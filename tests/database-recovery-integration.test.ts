import { afterEach, describe, expect, it, vi } from "vitest";
import { pool } from "@/lib/db";

describe.skipIf(process.env.VPN_INTEGRATION !== "true")("PostgreSQL connection loss", () => {
  afterEach(() => vi.restoreAllMocks());
  it.each(["idle", "checked out"])("recovers from termination of a %s backend without logging its client", async state => {
    const log = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    const control = await pool.connect();
    const target = await pool.connect();
    try {
      const { pid } = (await target.query("SELECT pg_backend_pid() AS pid")).rows[0];
      const ended = new Promise<void>(resolve => target.once("end", resolve));
      if (state === "idle") target.release();
      await control.query("SELECT pg_terminate_backend($1)", [pid]);
      await ended;
      if (state === "checked out") await expect(target.query("SELECT 1")).rejects.toThrow();
      expect((await pool.query("SELECT pg_backend_pid() AS pid")).rows[0].pid).not.toBe(pid);
      for (const [line] of log.mock.calls) expect(String(line)).toMatch(/^\S+ ERROR PostgreSQL connection interrupted\n$/);
    } finally {
      if (state === "checked out") target.release();
      control.release();
    }
  });
});
