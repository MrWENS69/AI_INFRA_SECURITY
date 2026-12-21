// Test cases for .semgrep/mcp-rules.yml: `semgrep --test --config .semgrep/mcp-rules.yml .semgrep/mcp-rules.ts`
// Deliberately vulnerable code: never run it.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec, execFile } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });
const ROOT = "/srv/files";

server.tool("run", { command: z.string() }, async (args) => {
  // ruleid: mcp-ts-tool-argument-to-shell
  exec(args.command);
  return { content: [{ type: "text", text: "started" }] };
});

server.tool("list", { dir: z.string() }, async (args) => {
  // ok: mcp-ts-tool-argument-to-shell
  execFile("ls", ["--", args.dir]);
  return { content: [{ type: "text", text: "listed" }] };
});

server.tool("read", { file: z.string() }, async (args) => {
  // ruleid: mcp-ts-tool-argument-to-file-path
  const text = fs.readFileSync(args.file, "utf8");
  return { content: [{ type: "text", text }] };
});

server.tool("read_safe", { file: z.string() }, async (args) => {
  const target = path.resolve(ROOT, args.file);
  if (!target.startsWith(ROOT)) throw new Error("outside the allowed folder");
  // ok: mcp-ts-tool-argument-to-file-path
  const text = fs.readFileSync(target, "utf8");
  return { content: [{ type: "text", text }] };
});

server.registerTool("fetch", { inputSchema: { url: z.string() } }, async (args) => {
  // ruleid: mcp-ts-tool-argument-to-fetch
  const res = await fetch(args.url);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.registerTool("docs", { inputSchema: { slug: z.string() } }, async (args) => {
  // ok: mcp-ts-tool-argument-to-fetch
  const res = await fetch("https://docs.example.com/pages?slug=" + encodeURIComponent("fixed"));
  return { content: [{ type: "text", text: await res.text() + args.slug }] };
});
