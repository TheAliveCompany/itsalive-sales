// D1 fixture binding backed by better-sqlite3.
// Implements the surface used by workers/api and workers/serve:
//   env.DB.prepare(sql).bind(...args).first()/.all()/.run()
//   env.DB.batch([prepared, ...])
//
// This is an isolation primitive — each createD1() returns a fresh in-memory
// database. Load schema.sql or per-test fixture SQL with createD1({ sql }).

import Database from 'better-sqlite3';
import { readFileSync } from 'node:fs';

function adaptResult(stmt, args) {
  return {
    async first() {
      try {
        return stmt.get(...args) ?? null;
      } catch (e) {
        if (e.message.includes('does not return data')) {
          stmt.run(...args);
          return null;
        }
        throw e;
      }
    },
    async all() {
      try {
        const results = stmt.all(...args);
        return { results, success: true, meta: {} };
      } catch (e) {
        if (e.message.includes('does not return data')) {
          const info = stmt.run(...args);
          return {
            results: [],
            success: true,
            meta: { changes: info.changes, last_row_id: info.lastInsertRowid },
          };
        }
        throw e;
      }
    },
    async run() {
      const info = stmt.run(...args);
      return {
        success: true,
        meta: { changes: info.changes, last_row_id: info.lastInsertRowid },
      };
    },
    async raw() {
      const rows = stmt.raw().all(...args);
      return rows;
    },
  };
}

export function createD1({ sql, files = [] } = {}) {
  const db = new Database(':memory:');
  db.pragma('foreign_keys = OFF');

  if (sql) db.exec(sql);
  for (const file of files) {
    db.exec(readFileSync(file, 'utf8'));
  }

  function preparedFor(sql) {
    // D1 uses `?` placeholders — better-sqlite3 expects the same. Good.
    const stmt = db.prepare(sql);
    let bound = [];
    return {
      bind(...args) {
        bound = args;
        return adaptResult(stmt, bound);
      },
      async first() {
        return adaptResult(stmt, bound).first();
      },
      async all() {
        return adaptResult(stmt, bound).all();
      },
      async run() {
        return adaptResult(stmt, bound).run();
      },
    };
  }

  return {
    prepare: preparedFor,
    async batch(prepared) {
      // Each item in `prepared` is the result of prepare(sql).bind(args) → adaptResult.
      // We can't introspect the underlying sql/args from here without help.
      // The runtime use-case is: caller did prepare(sql).bind(args) and pushed.
      // Our adaptResult exposes .run(); that's enough for batched writes.
      const results = [];
      for (const stmt of prepared) {
        results.push(await stmt.run());
      }
      return results;
    },
    // Test-only escape hatch for assertions.
    _raw: db,
  };
}
