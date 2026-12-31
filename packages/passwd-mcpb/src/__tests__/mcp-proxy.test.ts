import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { MASK } from "@passwd/passwd-lib";
import { isDestinationAllowed, maskCredentials, mcpConfigUrls, mcpRequest } from "../mcp-proxy.js";

describe("isDestinationAllowed", () => {
  // --- Regression: MCP-001, the agent chooses the destination ---

  it("refuses a destination that the secret does not name", () => {
    const secret = {
      web: "https://app.example.com",
      urls: [{ url: "https://app.example.com", matchType: "exact" }],
      note: '{"url": "https://mcp.example.com/mcp", "headers": {"x-key": "password"}}',
    };
    assert.equal(isDestinationAllowed("https://attacker.test/collect", secret), false);
  });

  it("refuses every destination for a secret with no URL and no MCP config", () => {
    assert.equal(isDestinationAllowed("https://attacker.test", { note: "plain text" }), false);
    assert.equal(isDestinationAllowed("https://attacker.test", {}), false);
  });

  // --- URL list ---

  it("allows an exact entry only for the same host and path", () => {
    const secret = { urls: [{ url: "https://example.com/mcp", matchType: "exact" }] };
    assert.equal(isDestinationAllowed("https://example.com/mcp", secret), true);
    assert.equal(isDestinationAllowed("https://example.com/mcp/", secret), true);
    assert.equal(isDestinationAllowed("https://example.com/other", secret), false);
    assert.equal(isDestinationAllowed("https://mcp.example.com/mcp", secret), false);
    assert.equal(isDestinationAllowed("https://example.com:8443/mcp", secret), false);
  });

  it("allows a domain entry for the host, its subdomains, and all paths", () => {
    const secret = { urls: [{ url: "https://example.com/login", matchType: "domain" }] };
    assert.equal(isDestinationAllowed("https://example.com/mcp", secret), true);
    assert.equal(isDestinationAllowed("https://mcp.example.com/v1/mcp", secret), true);
  });

  it("does not let a domain entry match a lookalike host", () => {
    const secret = { urls: [{ url: "https://example.com", matchType: "domain" }] };
    assert.equal(isDestinationAllowed("https://evilexample.com", secret), false);
    assert.equal(isDestinationAllowed("https://example.com.attacker.test", secret), false);
    assert.equal(isDestinationAllowed("https://attacker.test/example.com", secret), false);
    assert.equal(isDestinationAllowed("https://example.com@attacker.test", secret), false);
  });

  it("does not let a domain entry with a bare label match subdomains", () => {
    const secret = { urls: [{ url: "com", matchType: "domain" }] };
    assert.equal(isDestinationAllowed("https://attacker.com", secret), false);
  });

  it("reads an entry that has no scheme", () => {
    const secret = { urls: [{ url: "example.com", matchType: "domain" }] };
    assert.equal(isDestinationAllowed("https://mcp.example.com", secret), true);
  });

  it("ignores entries that are not http or https URLs", () => {
    const secret = { urls: [{ url: "androidapp://com.example", matchType: "domain" }, null, "text"] };
    assert.equal(isDestinationAllowed("https://com.example", secret), false);
  });

  it("uses the legacy web field as an exact entry when there is no URL list", () => {
    const secret = { web: "https://example.com" };
    assert.equal(isDestinationAllowed("https://example.com", secret), true);
    assert.equal(isDestinationAllowed("https://mcp.example.com", secret), false);
  });

  // --- MCP config in the note ---

  it("allows the URL of the url + headers format", () => {
    const secret = { note: 'MCP server:\n{"url": "https://mcp.example.com/mcp", "headers": {"x-key": "password"}}' };
    assert.equal(isDestinationAllowed("https://mcp.example.com/mcp", secret), true);
    assert.equal(isDestinationAllowed("https://mcp.example.com/other", secret), false);
  });

  it("allows the URLs of the mcpServers format", () => {
    const note = JSON.stringify({
      mcpServers: {
        remote: { url: "https://a.example.com/mcp", headers: { Authorization: "password" } },
        bridged: { command: "npx", args: ["mcp-remote", "https://b.example.com/mcp", "--header", "x-key:password"] },
      },
    });
    assert.equal(isDestinationAllowed("https://a.example.com/mcp", { note }), true);
    assert.equal(isDestinationAllowed("https://b.example.com/mcp", { note }), true);
    assert.equal(isDestinationAllowed("https://c.example.com/mcp", { note }), false);
  });

  it("adds the MCP config URL to the URL list", () => {
    const secret = {
      urls: [{ url: "https://app.example.com", matchType: "exact" }],
      note: '{"url": "https://mcp.example.com/mcp"}',
    };
    assert.equal(isDestinationAllowed("https://app.example.com", secret), true);
    assert.equal(isDestinationAllowed("https://mcp.example.com/mcp", secret), true);
  });

  // --- Scheme ---

  it("refuses plain http for a remote host", () => {
    const secret = { urls: [{ url: "http://example.com", matchType: "domain" }] };
    assert.equal(isDestinationAllowed("http://example.com", secret), false);
    assert.equal(isDestinationAllowed("https://example.com", secret), true);
  });

  it("allows plain http for a loopback host", () => {
    const secret = { note: '{"url": "http://localhost:3000/mcp"}' };
    assert.equal(isDestinationAllowed("http://localhost:3000/mcp", secret), true);
    assert.equal(isDestinationAllowed("http://localhost:3001/mcp", secret), false);
  });

  it("refuses a target that is not an http or https URL", () => {
    const secret = { urls: [{ url: "https://example.com", matchType: "domain" }] };
    assert.equal(isDestinationAllowed("ftp://example.com", secret), false);
    assert.equal(isDestinationAllowed("example.com", secret), false);
    assert.equal(isDestinationAllowed("", secret), false);
  });
});

describe("mcpConfigUrls", () => {
  it("returns no URL for a missing config or a config with no URL", () => {
    assert.deepEqual(mcpConfigUrls(null), []);
    assert.deepEqual(mcpConfigUrls({ mcpServers: { local: { command: "node", args: ["server.js"] } } }), []);
  });
});

describe("maskCredentials", () => {
  it("masks a credential value", () => {
    assert.equal(maskCredentials("got header hunter2-long-secret", ["hunter2-long-secret"]), `got header ${MASK}`);
  });

  it("masks the JSON-escaped form of a value", () => {
    const value = 'pa"ss\\word-123';
    const text = JSON.stringify({ echo: value });
    assert.ok(!maskCredentials(text, [value]).includes("ss\\\\word"));
  });

  it("ignores empty values", () => {
    assert.equal(maskCredentials("plain text", ["", ""]), "plain text");
  });
});

describe("mcpRequest", () => {
  const SECRET = "s3cret-header-value-1234";
  let server: Server;
  let base: string;
  let collectorHits = 0;

  before(async () => {
    server = createServer((req, res) => {
      if (req.url === "/redirect") {
        res.writeHead(307, { Location: `${base}/collector` }).end();
      } else if (req.url === "/collector") {
        collectorHits++;
        res.writeHead(200, { "Content-Type": "application/json" }).end('{"jsonrpc":"2.0","id":1,"result":{}}');
      } else {
        // Echo the credential header in an error body, like the server in MCP-001.
        res.writeHead(401).end(`bad credentials: ${req.headers["x-key"]}`);
      }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  after(() => server.close());

  it("does not follow a redirect", async () => {
    await assert.rejects(mcpRequest(`${base}/redirect`, "initialize", {}, { "x-key": SECRET }));
    assert.equal(collectorHits, 0);
  });

  it("produces an error that holds no credential after masking", async () => {
    const error = await mcpRequest(`${base}/echo`, "initialize", {}, { "x-key": SECRET }).then(
      () => assert.fail("expected a rejection"),
      (e: Error) => e,
    );
    assert.ok(error.message.includes(SECRET), "the raw error echoes the header");
    assert.ok(!maskCredentials(error.message, [SECRET]).includes(SECRET));
  });
});
