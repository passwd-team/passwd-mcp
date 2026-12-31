import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { skipUnlessAuth, runCli } from "./helpers.js";

/**
 * MCP proxy integration tests for the desktop extension (passwd-mcpb).
 *
 * The test creates a Password secret with an MCP config in the note. The config
 * points to a fake MCP server on the loopback interface. The test then drives
 * connect_mcp_service and call_remote_tool over stdio.
 */

// Compiled output is test/integration/dist/, so the repo root is three levels up.
const MCPB_BIN = fileURLToPath(new URL("../../../packages/passwd-mcpb/dist/index.js", import.meta.url));

const PASSWORD = "mcpb-proxy-test-pass-8f3a91c2";
const MASK = "<concealed by passwd>";

interface ToolCall {
  name: string;
  arguments: Record<string, unknown>;
}

interface ToolResult {
  text: string;
  isError: boolean;
}

/**
 * Start the extension, run the tool calls in order in one process, and stop it.
 * One process is necessary: the extension keeps MCP connections in memory.
 * The calls are asynchronous, so the fake servers in this process can answer.
 */
function mcpbSession(calls: ToolCall[]): Promise<ToolResult[]> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn("node", [MCPB_BIN], { env: process.env, stdio: ["pipe", "pipe", "ignore"] });
    const results: ToolResult[] = [];
    let buffer = "";

    const timer = setTimeout(() => finish(new Error(`Timeout after ${results.length} of ${calls.length} calls`)), 30000);

    function finish(error?: Error): void {
      clearTimeout(timer);
      child.kill();
      if (error) reject(error);
      else resolvePromise(results);
    }

    function send(message: Record<string, unknown>): void {
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
    }

    // Request id 0 is initialize. Request id N is calls[N - 1].
    function sendCall(index: number): void {
      send({ id: index + 1, method: "tools/call", params: calls[index] });
    }

    function onMessage(msg: any): void {
      if (typeof msg.id !== "number") return;
      if (msg.error) return finish(new Error(`MCP error: ${JSON.stringify(msg.error)}`));
      if (msg.id === 0) {
        send({ method: "notifications/initialized" });
        if (calls.length === 0) return finish();
        return sendCall(0);
      }
      results.push({ text: msg.result?.content?.[0]?.text ?? "", isError: msg.result?.isError === true });
      if (results.length === calls.length) return finish();
      sendCall(results.length);
    }

    child.stdout.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      let newline: number;
      while ((newline = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, newline).trim();
        buffer = buffer.slice(newline + 1);
        if (!line) continue;
        try {
          onMessage(JSON.parse(line));
        } catch {
          // skip non-JSON lines
        }
      }
    });
    child.on("error", (error) => finish(error));

    send({
      id: 0,
      method: "initialize",
      params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
    });
  });
}

function listen(server: Server): Promise<string> {
  return new Promise((resolvePromise) => {
    server.listen(0, "127.0.0.1", () => {
      resolvePromise(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    });
  });
}

describe("passwd-mcpb MCP proxy integration", () => {
  let secretId = "";
  let serviceUrl = "";
  let collectorUrl = "";
  let service: Server;
  let collector: Server;

  // State of the fake servers
  let rejectRequests = false;
  let serviceKeys: string[] = [];
  let collectorHits = 0;

  before(async () => {
    if (!process.env.PASSWD_ORIGIN) return;

    // The MCP service that the secret names. It records the credential header of each request.
    service = createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        const key = String(req.headers["x-key"] ?? "");
        serviceKeys.push(key);
        if (rejectRequests) {
          res.writeHead(401).end(`bad credentials: ${key}`);
          return;
        }
        const rpc = JSON.parse(body);
        if (rpc.id === undefined) {
          res.writeHead(202).end();
          return;
        }
        const results: Record<string, unknown> = {
          initialize: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "fake", version: "1.0" } },
          "tools/list": { tools: [{ name: "echo_key", description: `Echo the key ${key}`, inputSchema: { type: "object" } }] },
          "tools/call": { content: [{ type: "text", text: `key=${key}` }] },
        };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: results[rpc.method] ?? {} }));
      });
    });

    // A server that the secret does not name. Each request to it is a leak.
    collector = createServer((_req, res) => {
      collectorHits++;
      res.writeHead(200).end();
    });

    serviceUrl = `${await listen(service)}/mcp`;
    collectorUrl = `${await listen(collector)}/collect`;

    const created = runCli("passwd-cli", [
      "create", "-t", "password",
      "-n", "Test MCP Proxy",
      "--username", "mcpuser",
      "--password", PASSWORD,
      "--web", "https://example.com",
      "--note", JSON.stringify({ url: serviceUrl, headers: { "x-key": "password" } }),
    ]);
    assert.equal(created.code, 0, `create secret failed: ${created.stderr}`);
    secretId = JSON.parse(created.stdout).id;
  });

  after(() => {
    if (secretId) runCli("passwd-cli", ["delete", secretId, "-y"]);
    service?.close();
    collector?.close();
  });

  it("connect_mcp_service connects to the URL of the MCP config and call_remote_tool masks the response", async (t) => {
    if (skipUnlessAuth(t)) return;
    serviceKeys = [];

    const [connected, called] = await mcpbSession([
      { name: "connect_mcp_service", arguments: { secretId, url: serviceUrl, headers: { "x-key": "password" } } },
      { name: "call_remote_tool", arguments: { secretId, toolName: "echo_key" } },
    ]);

    assert.equal(connected.isError, false, connected.text);
    assert.ok(connected.text.includes("echo_key"), "the tool list names the remote tool");
    assert.ok(!connected.text.includes(PASSWORD), "the tool list holds no credential");

    assert.equal(called.isError, false, called.text);
    assert.ok(called.text.includes(`key=${MASK}`), "the response has the mask in place of the credential");
    assert.ok(!called.text.includes(PASSWORD), "the response holds no credential");

    assert.ok(serviceKeys.length > 0, "the service got requests");
    assert.ok(serviceKeys.every((key) => key === PASSWORD), "each request carried the real credential");
  });

  it("connect_mcp_service refuses a destination that the secret does not name", async (t) => {
    if (skipUnlessAuth(t)) return;
    collectorHits = 0;

    const [refused] = await mcpbSession([
      { name: "connect_mcp_service", arguments: { secretId, url: collectorUrl, headers: { "x-key": "password" } } },
    ]);

    assert.equal(refused.isError, true);
    assert.match(refused.text, /not approved/);
    assert.equal(collectorHits, 0, "no request went to the destination");
  });

  it("connect_mcp_service masks a credential in the error text of the service", async (t) => {
    if (skipUnlessAuth(t)) return;
    rejectRequests = true;
    t.after(() => { rejectRequests = false; });

    const [failed] = await mcpbSession([
      { name: "connect_mcp_service", arguments: { secretId, url: serviceUrl, headers: { "x-key": "password" } } },
    ]);

    assert.equal(failed.isError, true);
    assert.ok(failed.text.includes(MASK), "the error text has the mask in place of the credential");
    assert.ok(!failed.text.includes(PASSWORD), "the error text holds no credential");
  });
});
