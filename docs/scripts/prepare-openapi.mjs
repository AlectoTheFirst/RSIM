import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { apiSections } from './api-sections.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const source = resolve(root, '../crates/rsim-api/openapi.json');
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

// Keep presentation metadata in the site copy. Operation IDs determine published URLs.
const operations = new Map();
for (const path of Object.values(doc.paths)) {
  for (const operation of Object.values(path)) {
    if (!operation.operationId) continue;
    operations.set(operation.operationId, operation);
    for (const parameter of operation.parameters ?? []) {
      if (parameter.in === 'path' && parameter.name === 'twin') parameter.example = 'store';
    }
  }
}

const query = operations.get('createQuery');
const summaries = new Set();
doc.tags = Object.keys(apiSections).map(name => ({ name }));
for (const [section, labels] of Object.entries(apiSections)) {
  for (const [id, summary] of Object.entries(labels)) {
    const operation = operations.get(id);
    if (!operation) throw new Error(`Missing or repeated API operation: ${id}`);
    // The endpoint index matches the sidebar label to the operation summary.
    if (summaries.has(summary)) throw new Error(`Repeated endpoint label: ${summary}`);
    summaries.add(summary);
    operation.tags = [section];
    operation.summary = summary;
    operations.delete(id);
  }
}
if (operations.size) throw new Error(`Assign ${[...operations.keys()].join(', ')} to a section in api-sections.mjs`);

query.description = 'Send a path or packet set to a twin. The [REST API guide](/RSIM/rsim/rest-api/#submit-a-query) shows how to retrieve the answer.';
const request = {
  mode: 'path',
  'source.ip': '10.22.110.21',
  'source.port': 40000,
  'destination.ip': '10.11.10.11',
  'destination.port': 443,
  'network.transport': 'tcp',
};
query.requestBody.content['application/json'].example = request;

// For this short query, the identifier encodes the arguments in sorted key order.
const qid = 'q' + Buffer.from(JSON.stringify(request, Object.keys(request).sort())).toString('base64url');
const href = `/v1/twins/snapshot-2026-11-02-100000/queries/${qid}`;
const redirect = query.responses['303'];
redirect.description = 'Follow the URL in the Location header with GET to retrieve the answer on the selected snapshot.';
redirect.headers = {
  Location: { description: 'Query URL on the resolved snapshot', schema: { type: 'string' }, example: href },
};
redirect.content['application/json'].example = { rsim_json: 2, kind: 'query_ref', qid, href };
redirect.content['application/json'].schema = {
  type: 'object',
  required: ['rsim_json', 'kind', 'qid', 'href'],
  properties: {
    rsim_json: { type: 'integer', const: 2 },
    kind: { type: 'string', const: 'query_ref' },
    qid: { type: 'string', description: 'Query identifier' },
    href: { type: 'string', description: 'The URL in the Location header' },
  },
};

mkdirSync(dirname(target), { recursive: true });
writeFileSync(target, JSON.stringify(doc, null, 2) + '\n', 'utf8');
