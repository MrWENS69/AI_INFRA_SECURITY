// TypeScript test cases for .semgrep/js-rules.yml (semgrep --test). Deliberately vulnerable: excluded from scans.
import { exec } from "child_process";
import type { Request, Response } from "express";

export async function handler(req: Request, res: Response, db: { query: (s: string, v?: unknown[]) => Promise<unknown> }) {
  const id: string = String(req.params.id);
  // ruleid: js-sql-built-from-strings
  await db.query(`SELECT * FROM users WHERE id = ${id}`);
  // ok: js-sql-built-from-strings
  await db.query("SELECT * FROM users WHERE id = $1", [id]);
  // ruleid: js-command-built-from-strings
  exec("convert " + id + " out.png");
  // ruleid: js-express-reflected-request-data
  res.send(`<p>${req.query.q}</p>`);
}

// ruleid: js-tls-verification-disabled
export const insecure = { host: "example.com", rejectUnauthorized: false };
