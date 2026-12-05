import { describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { makeEnv, normalizeMigrationStatement } from "./helpers/env";

describe("normalizeMigrationStatement", () => {
  it("strips line and block SQL comments while preserving quoted literals", () => {
    const sql = `-- leading migration comment
CREATE TABLE sample_comments (
  id TEXT PRIMARY KEY, -- inline comment
  note TEXT DEFAULT '--not-a-comment', /* inline block comment */
  quoted TEXT DEFAULT 'it''s -- still literal'
);
-- trailing comment`;

    const normalized = normalizeMigrationStatement(sql);

    expect(normalized).not.toContain("leading migration comment");
    expect(normalized).not.toContain("inline comment");
    expect(normalized).not.toContain("inline block comment");
    expect(normalized).not.toContain("trailing comment");
    expect(normalized).toContain("'--not-a-comment'");
    expect(normalized).toContain("'it''s -- still literal'");
    expect(normalized).not.toContain("\n");
  });

  it("returns empty string for comment-only chunks", () => {
    const normalized = normalizeMigrationStatement(
      "-- only a comment\n/* and a block comment */\n",
    );

    expect(normalized).toBe("");
  });

  it("executes commented migration SQL cleanly against real Miniflare D1", async () => {
    const env = await makeEnv();
    const statement = normalizeMigrationStatement(`-- table with comments
CREATE TABLE migration_comment_test (
  id TEXT PRIMARY KEY, -- primary key
  note TEXT DEFAULT '--kept'
);`);

    await env.ALTERAN_DB.exec(statement);
    await env.ALTERAN_DB.prepare(
      "INSERT INTO migration_comment_test (id) VALUES (?)",
    ).bind("row-1").run();
    const row = await env.ALTERAN_DB.prepare(
      "SELECT id, note FROM migration_comment_test WHERE id = ?",
    ).bind("row-1").first<{ id: string; note: string }>();

    expect(row).toEqual({ id: "row-1", note: "--kept" });
  });
});
