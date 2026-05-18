#!/usr/bin/env node
// Schema drift inventory.
//
// Scans workers/api/src/index.js and workers/serve/src/index.js for D1 table
// names referenced at runtime (SELECT/INSERT/UPDATE/DELETE), then compares to
// the table definitions in workers/api/schema.sql.
//
// Output: a deterministic markdown report at reports/schema-drift.md plus a
// short stdout summary.
//
// This is a static-analysis pass — it does not require a running DB.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const SOURCES = [
  { label: 'workers/api',   path: 'workers/api/src/index.js' },
  { label: 'workers/serve', path: 'workers/serve/src/index.js' },
];
const SCHEMA_PATH = 'workers/api/schema.sql';

// SQL keywords that precede a table identifier in a runtime statement.
const KEYWORDS = [
  ['SELECT', /\bFROM\s+([A-Za-z_][A-Za-z0-9_]*)/g],
  ['INSERT', /\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+([A-Za-z_][A-Za-z0-9_]*)/g],
  ['UPDATE', /\bUPDATE\s+([A-Za-z_][A-Za-z0-9_]*)/g],
  ['DELETE', /\bDELETE\s+FROM\s+([A-Za-z_][A-Za-z0-9_]*)/g],
  ['JOIN',   /\bJOIN\s+([A-Za-z_][A-Za-z0-9_]*)/g],
];

function extractTablesFromCode(source) {
  const refs = new Map(); // table -> Set(verbs)
  for (const [verb, re] of KEYWORDS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(source))) {
      const table = m[1].toLowerCase();
      if (!refs.has(table)) refs.set(table, new Set());
      refs.get(table).add(verb);
    }
  }
  return refs;
}

// SQL keywords that can appear as bare identifiers — never count them as
// column names, regardless of extraction source.
const COLUMN_NOISE = new Set([
  'select', 'from', 'where', 'group', 'order', 'limit', 'offset',
  'set', 'values', 'using', 'as', 'on', 'and', 'or', 'not', 'null',
  'returning', 'do', 'nothing', 'when', 'then', 'else', 'end', 'case',
  'is', 'in', 'between', 'like', 'asc', 'desc', 'distinct', 'all',
]);

// Common JS Array / Object / Promise property names. Applied ONLY to the
// qualified-ref scanner (`<table>.<col>`), since worker code uses idioms
// like `apps.length`, `apps.map(...)`, `result.results` etc. — without the
// filter the scanner would log those as "column on table apps". Not applied
// to INSERT/UPDATE extraction, where these names can be legitimate columns
// (e.g. `INSERT INTO app_data (... data ...)`).
const JS_PROPERTY_NOISE = new Set([
  'length', 'map', 'filter', 'find', 'reduce', 'foreach', 'some', 'every',
  'push', 'pop', 'shift', 'unshift', 'slice', 'splice', 'concat', 'join',
  'sort', 'reverse', 'includes', 'indexof', 'lastindexof',
  'keys', 'entries', 'fromentries', 'assign',
  'then', 'catch', 'finally', 'constructor', 'prototype', 'tostring',
  'results', 'rows', 'success', 'meta', 'changes', 'last_row_id',
]);

// Pull column references out of worker SQL. Three signal sources:
//   1. INSERT INTO <table> (col, col, ...) — explicit column list (high confidence).
//   2. UPDATE <table> SET col = ..., col = ... — LHS identifiers (high confidence).
//   3. Qualified refs <table_or_alias>.<col>, scoped to identifiers that match
//      a real table name or its first-letter alias — best effort for SELECT.
//
// Unqualified column references in SELECT lists / WHERE clauses are NOT
// captured: tying them to the right table without a real SQL parser is too
// noisy. The report header calls out this scope explicitly so a reviewer
// can see the bound.
function extractColumnsFromCode(source, knownTables) {
  const refs = new Map(); // table -> Set(column)

  const addRef = (table, col, source = 'explicit') => {
    if (!table || !col) return;
    const t = table.toLowerCase();
    const c = col.toLowerCase();
    if (SQL_NOISE.has(t) || SQL_NOISE.has(c) || COLUMN_NOISE.has(c)) return;
    // Extra noise filter for the ambiguous qualified-ref scanner only.
    if (source === 'qualified' && JS_PROPERTY_NOISE.has(c)) return;
    if (!/^[a-z_][a-z0-9_]*$/.test(c)) return;
    if (!refs.has(t)) refs.set(t, new Set());
    refs.get(t).add(c);
  };

  // 1. INSERT INTO <table> (cols)
  const insertColsRe = /\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]+)\)/gi;
  let m;
  while ((m = insertColsRe.exec(source))) {
    const table = m[1];
    for (const raw of m[2].split(',')) {
      const c = raw.trim().replace(/^["`\[]|["`\]]$/g, '');
      addRef(table, c);
    }
  }

  // 2. UPDATE <table> SET col = ..., col = ...
  const updateRe = /\bUPDATE\s+([A-Za-z_][A-Za-z0-9_]*)\s+SET\s+([\s\S]+?)(?:\bWHERE\b|\bRETURNING\b|[;`'"]|\$\{)/gi;
  while ((m = updateRe.exec(source))) {
    const table = m[1];
    const body = m[2];
    let depth = 0;
    let buf = '';
    const parts = [];
    for (const ch of body) {
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      if (ch === ',' && depth === 0) { parts.push(buf); buf = ''; }
      else buf += ch;
    }
    if (buf.trim()) parts.push(buf);
    for (const p of parts) {
      const cm = p.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=/);
      if (cm) addRef(table, cm[1]);
    }
  }

  // 3. Qualified refs: <table>.<col>, where <table> is a real table name.
  if (knownTables && knownTables.size) {
    for (const table of knownTables) {
      const re = new RegExp(`\\b${table}\\.([A-Za-z_][A-Za-z0-9_]*)\\b`, 'gi');
      let qm;
      while ((qm = re.exec(source))) {
        addRef(table, qm[1], 'qualified');
      }
    }
  }

  return refs;
}

function extractSchemaTables(sql) {
  const tables = new Map(); // table -> [columns]
  const re = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([\s\S]*?)\)\s*;/gi;
  let m;
  while ((m = re.exec(sql))) {
    const name = m[1].toLowerCase();
    const body = m[2];
    const columns = [];
    // crude column parse: split on commas at depth 0
    let depth = 0;
    let buf = '';
    const lines = [];
    for (const ch of body) {
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      if (ch === ',' && depth === 0) { lines.push(buf.trim()); buf = ''; }
      else buf += ch;
    }
    if (buf.trim()) lines.push(buf.trim());
    for (const line of lines) {
      const stripped = line.replace(/--[^\n]*/g, '').trim();
      if (!stripped) continue;
      const upper = stripped.toUpperCase();
      if (upper.startsWith('PRIMARY KEY') || upper.startsWith('FOREIGN KEY')
       || upper.startsWith('UNIQUE') || upper.startsWith('CHECK')) continue;
      const colMatch = stripped.match(/^([A-Za-z_][A-Za-z0-9_]*)/);
      if (colMatch) columns.push(colMatch[1].toLowerCase());
    }
    tables.set(name, columns);
  }
  return tables;
}

function loadCode(path) {
  return readFileSync(resolve(ROOT, path), 'utf8');
}

// SQL noise words that look like identifiers when ON CONFLICT DO UPDATE SET …
// matches our verb regex.
const SQL_NOISE = new Set([
  'set', 'values', 'where', 'from', 'select', 'insert', 'update', 'delete',
  'into', 'using', 'as', 'on', 'and', 'or', 'order', 'group', 'limit', 'with',
  'returning', 'do', 'nothing',
]);

function maskStringsAndComments(source) {
  // No-op. A regex-based comment-strip can't tell `/*` and `*/` inside a JS
  // template literal apart from real block comments, and the worker source
  // has both. We accept that table names mentioned inside *real* block
  // comments will show up as references — false positives are easy to spot
  // by name and rare in practice.
  return source;
}

function run() {
  const codeByLabel = new Map();
  const allRefs = new Map(); // table -> Map(label -> Set(verbs))
  for (const src of SOURCES) {
    const raw = loadCode(src.path);
    const masked = maskStringsAndComments(raw);
    codeByLabel.set(src.label, masked);
    const refs = extractTablesFromCode(masked);
    for (const [table, verbs] of refs) {
      if (!allRefs.has(table)) allRefs.set(table, new Map());
      allRefs.get(table).set(src.label, verbs);
    }
  }

  const schemaTables = extractSchemaTables(loadCode(SCHEMA_PATH));

  // Strip SQL keywords (e.g. `set` matched from `ON CONFLICT DO UPDATE SET`)
  // and CREATE-TABLE-only noise (table/index/view).
  const noise = new Set([...SQL_NOISE, 'table', 'temp', 'temporary', 'index', 'view']);
  for (const t of [...allRefs.keys()]) {
    if (noise.has(t)) allRefs.delete(t);
  }

  const referenced = [...allRefs.keys()].sort();
  const defined = [...schemaTables.keys()].sort();

  const missingInSchema = referenced.filter(t => !schemaTables.has(t));
  const unusedInCode = defined.filter(t => !allRefs.has(t));

  // Column-level drift: for each table that is BOTH referenced and defined,
  // compare referenced columns (from INSERT col list, UPDATE SET, and qualified
  // <table>.<col> refs) against schema column definitions. We only emit
  // gap rows for tables that appear in both worlds — if the whole table is
  // missing from schema, the table-level gap above already captures it.
  const knownTables = new Set([...schemaTables.keys(), ...referenced]);
  const allColRefs = new Map(); // table -> Map(label -> Set(cols))
  for (const src of SOURCES) {
    const cols = extractColumnsFromCode(codeByLabel.get(src.label), knownTables);
    for (const [t, set] of cols) {
      if (!allColRefs.has(t)) allColRefs.set(t, new Map());
      allColRefs.get(t).set(src.label, set);
    }
  }

  const columnGaps = []; // { table, missing: [cols], referencedBy: { api: Set, serve: Set } }
  for (const t of referenced) {
    if (!schemaTables.has(t)) continue; // captured by table-level missing list
    const defined = new Set(schemaTables.get(t));
    const usage = allColRefs.get(t) || new Map();
    const refdCols = new Set();
    for (const set of usage.values()) for (const c of set) refdCols.add(c);
    const missing = [...refdCols].filter(c => !defined.has(c)).sort();
    if (missing.length) {
      columnGaps.push({ table: t, missing, refdCols: [...refdCols].sort() });
    }
  }

  // Also track unused columns: schema-defined but never referenced. Best-effort
  // — only columns that DO appear in INSERT/UPDATE/qualified-select extraction
  // count as referenced, so this can over-report for columns only used in
  // unqualified SELECT lists.
  const unusedColumns = []; // { table, cols: [...] }
  for (const t of defined) {
    if (!schemaTables.has(t)) continue;
    const dcols = schemaTables.get(t);
    if (!dcols || !dcols.length) continue;
    const usage = allColRefs.get(t) || new Map();
    const refdCols = new Set();
    for (const set of usage.values()) for (const c of set) refdCols.add(c);
    const unused = dcols.filter(c => !refdCols.has(c));
    if (unused.length === dcols.length && refdCols.size === 0) {
      // No column refs extracted for this table — likely unqualified SELECTs
      // only. Skip to avoid spurious "everything is unused" noise.
      continue;
    }
    if (unused.length) unusedColumns.push({ table: t, cols: unused });
  }

  const lines = [];
  lines.push('# D1 Schema Drift Report');
  lines.push('');
  lines.push('Generated by `tests/schema-drift.mjs`. Static-analysis inventory of D1 table and column references in `workers/api/src/index.js` + `workers/serve/src/index.js`, compared against `workers/api/schema.sql`.');
  lines.push('');
  lines.push('**Scope of column extraction:** explicit column lists in `INSERT INTO t (...)`, LHS identifiers in `UPDATE t SET col = ...`, and qualified `t.col` references. Unqualified column names in `SELECT` / `WHERE` clauses are not tied to a table by this static pass — treat the "unused in code" column list as best-effort. Tables flagged whole-table missing already capture all of their columns implicitly.');
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push(`- Tables referenced in code: **${referenced.length}**`);
  lines.push(`- Tables defined in schema:  **${defined.length}**`);
  lines.push(`- Referenced but **not defined** in schema: **${missingInSchema.length}**`);
  lines.push(`- Defined but **not referenced** in code:  **${unusedInCode.length}**`);
  lines.push(`- Tables with **column-level gaps** (referenced cols missing from schema): **${columnGaps.length}**`);
  lines.push(`- Tables with **unused columns** (schema-defined, not seen in extracted refs): **${unusedColumns.length}**`);
  lines.push('');
  lines.push('## Tables referenced in code but missing from schema');
  lines.push('');
  if (missingInSchema.length === 0) {
    lines.push('_(none)_');
  } else {
    lines.push('| Table | api | serve |');
    lines.push('|-------|-----|-------|');
    for (const t of missingInSchema) {
      const usage = allRefs.get(t);
      const apiVerbs = usage.get('workers/api') ? [...usage.get('workers/api')].join(' ') : '';
      const serveVerbs = usage.get('workers/serve') ? [...usage.get('workers/serve')].join(' ') : '';
      lines.push(`| \`${t}\` | ${apiVerbs} | ${serveVerbs} |`);
    }
  }
  lines.push('');
  lines.push('## Tables defined in schema but not referenced in code');
  lines.push('');
  if (unusedInCode.length === 0) {
    lines.push('_(none)_');
  } else {
    for (const t of unusedInCode) lines.push(`- \`${t}\``);
  }
  lines.push('');
  lines.push('## Column-level gaps');
  lines.push('');
  lines.push('Tables that *are* defined in schema, but where the code references columns that are not declared. Each gap is a migration candidate or a documented intentional gap.');
  lines.push('');
  if (columnGaps.length === 0) {
    lines.push('_(none — every column extracted from INSERT/UPDATE/qualified-SELECT matches a defined column)_');
  } else {
    lines.push('| Table | Missing columns | All columns referenced in code |');
    lines.push('|-------|-----------------|--------------------------------|');
    for (const gap of columnGaps) {
      lines.push(`| \`${gap.table}\` | ${gap.missing.map(c => `\`${c}\``).join(', ')} | ${gap.refdCols.map(c => `\`${c}\``).join(', ')} |`);
    }
  }
  lines.push('');
  lines.push('## Columns defined in schema but not seen in extracted refs');
  lines.push('');
  lines.push('Best-effort: a column listed here may still be used in an unqualified SELECT list (not captured by static extraction). Use this to spot likely-dead columns; verify by grepping the source before dropping.');
  lines.push('');
  if (unusedColumns.length === 0) {
    lines.push('_(none, or every defined table had no extractable column refs)_');
  } else {
    lines.push('| Table | Unused columns |');
    lines.push('|-------|----------------|');
    for (const u of unusedColumns) {
      lines.push(`| \`${u.table}\` | ${u.cols.map(c => `\`${c}\``).join(', ')} |`);
    }
  }
  lines.push('');
  lines.push('## Full table reference map');
  lines.push('');
  lines.push('| Table | Defined | api | serve |');
  lines.push('|-------|---------|-----|-------|');
  const allTables = new Set([...referenced, ...defined]);
  for (const t of [...allTables].sort()) {
    const inSchema = schemaTables.has(t) ? 'yes' : '—';
    const usage = allRefs.get(t) || new Map();
    const apiVerbs = usage.get('workers/api') ? [...usage.get('workers/api')].sort().join(' ') : '—';
    const serveVerbs = usage.get('workers/serve') ? [...usage.get('workers/serve')].sort().join(' ') : '—';
    lines.push(`| \`${t}\` | ${inSchema} | ${apiVerbs} | ${serveVerbs} |`);
  }
  lines.push('');

  const reportPath = resolve(ROOT, 'reports/schema-drift.md');
  mkdirSync(dirname(reportPath), { recursive: true });
  writeFileSync(reportPath, lines.join('\n'));

  return {
    referenced: referenced.length,
    defined: defined.length,
    missingInSchema,
    unusedInCode,
    columnGaps,
    unusedColumns,
    reportPath,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = run();
  console.log(`schema-drift: ${result.referenced} tables referenced, ${result.defined} defined, ${result.missingInSchema.length} missing-from-schema, ${result.unusedInCode.length} unused-in-code, ${result.columnGaps.length} tables with column-level gaps, ${result.unusedColumns.length} tables with unused columns`);
  console.log(`report: ${result.reportPath}`);
}

export { run };
