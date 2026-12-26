import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const source = resolve(root, '../crates/rsim-api/installed.openapi.json');
const target = resolve(root, '.astro/openapi.json');

const doc = JSON.parse(readFileSync(source, 'utf8'));

function normalizeSchema(value) {
  if (value === true) return {};
  if (value === false) return { not: {} };
  if (Array.isArray(value)) return value.map(normalizeSchema);
  if (value === null || typeof value !== 'object') return value;

  for (const [key, child] of Object.entries(value)) {
    if (key === 'properties' || key === 'patternProperties' || key === '$defs' || key === 'definitions') {
      if (child && typeof child === 'object' && !Array.isArray(child)) {
        for (const [prop, propSchema] of Object.entries(child)) {
          child[prop] = normalizeSchema(propSchema);
        }
      }
    } else if (key === 'items' || key === 'not' || key === 'contains' || key === 'propertyNames') {
      value[key] = normalizeSchema(child);
    } else if (key === 'prefixItems' || key === 'allOf' || key === 'anyOf' || key === 'oneOf') {
      if (Array.isArray(child)) {
        value[key] = child.map(normalizeSchema);
      }
    } else if (key === 'additionalProperties') {
      if (child && typeof child === 'object') {
        value[key] = normalizeSchema(child);
      }
    }
  }

  return value;
}

function walk(node) {
  if (Array.isArray(node)) {
    for (const item of node) walk(item);
    return;
  }
  if (node === null || typeof node !== 'object') return;

  for (const [key, child] of Object.entries(node)) {
    if (key === 'schema') {
      node[key] = normalizeSchema(child);
    } else if (key === 'schemas' && child && typeof child === 'object' && !Array.isArray(child)) {
      for (const [name, schema] of Object.entries(child)) {
        child[name] = normalizeSchema(schema);
      }
    } else {
      walk(child);
    }
  }
}

walk(doc);

mkdirSync(dirname(target), { recursive: true });
writeFileSync(target, JSON.stringify(doc, null, 2) + '\n', 'utf8');
