import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { Secret, SecretListItem } from "@passwd/passwd-lib";
import { redactSecretListItem } from "@passwd/passwd-lib";
import { formatSecretRow } from "../util/format.js";
import { resolveFieldValue, resolveFileBytes } from "../util/resolve-field.js";

// Regression: MCP-004. The API returns the full secret also for a user who has
// only the autofillOnly permission. The agent CLI must not use such a secret.

const shared = {
  id: "s1",
  type: "password",
  name: "Shared login",
  username: "owner@example.com",
  password: "s3cret",
  web: "https://example.com",
  file: { name: "key.pem", data: "data:text/plain;base64,c2VjcmV0" },
  userPermissions: ["autofillOnly"],
} as unknown as Secret;

describe("secret with no read access", () => {
  it("is refused for an injection of a field", () => {
    assert.throws(() => resolveFieldValue(shared, "s1", "password"), /No read access to secret 's1'/);
    assert.throws(() => resolveFieldValue(shared, "s1", "username"), /No read access to secret 's1'/);
  });

  it("is refused for an injection of the attachment", () => {
    assert.throws(() => resolveFieldValue(shared, "s1", "file"), /No read access to secret 's1'/);
    assert.throws(() => resolveFileBytes(shared, "s1"), /No read access to secret 's1'/);
  });

  it("shows only the ID, type and name in a list row", () => {
    const row = formatSecretRow(redactSecretListItem(shared as unknown as SecretListItem));
    assert.equal(row, "s1\tpassword\tShared login");
  });

  it("is injected when the user has read access", () => {
    const readable = { ...shared, userPermissions: ["read"] } as unknown as Secret;
    assert.equal(resolveFieldValue(readable, "s1", "password"), "s3cret");
  });
});
