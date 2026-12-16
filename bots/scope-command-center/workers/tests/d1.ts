// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { readdirSync, readFileSync } from 'node:fs';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { DatabaseSync } from 'node:sqlite';

/** Tests run from the repository root. */
const MIGRATIONS = 'bots/scope-command-center/workers/migrations';

type Bind = null | number | bigint | string;
interface Sqlite {
  exec(sql: string): void;
  prepare(sql: string): {
    run(...b: Bind[]): { changes: number | bigint; lastInsertRowid: number | bigint };
    get(...b: Bind[]): unknown;
    all(...b: Bind[]): unknown[];
  };
}

/** A real SQLite database behind the D1 calls this bot uses, with the bot's real migrations applied. */
export function sqliteD1() {
  const sqlite: Sqlite = new DatabaseSync(':memory:');
  const files = (readdirSync(MIGRATIONS) as string[]).filter((n) => n.endsWith('.sql')).sort();
  for (const f of files) sqlite.exec(readFileSync(`${MIGRATIONS}/${f}`, 'utf8') as string);

  const prepare = (sql: string) => {
    let binds: Bind[] = [];
    const st = {
      bind(...b: unknown[]) { binds = b as Bind[]; return st; },
      async run() {
        const r = sqlite.prepare(sql).run(...binds);
        return { success: true, meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
      },
      async first() { return sqlite.prepare(sql).get(...binds) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...binds) }; },
    };
    return st;
  };
  const db = {
    prepare,
    async batch(stmts: { run(): Promise<unknown> }[]) {
      // like D1, a batch is one transaction: if a statement fails, none of them stays
      const out = [];
      sqlite.exec('BEGIN');
      try {
        for (const s of stmts) out.push(await s.run());
        sqlite.exec('COMMIT');
      } catch (e) {
        sqlite.exec('ROLLBACK');
        throw e;
      }
      return out;
    },
    sqlite,
  };
  return db as unknown as D1Database & { sqlite: Sqlite };
}
