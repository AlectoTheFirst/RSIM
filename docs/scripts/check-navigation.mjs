import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { parse } from 'parse5';

const dist = new URL('../dist/', import.meta.url);
const files = readdirSync(dist, { recursive: true }).filter((file) => file.endsWith('.html'));
const routes = new Set(files.filter((file) => file !== '404.html').map(route));

const guides = readdirSync(new URL('../src/content/docs/rsim/', import.meta.url), { recursive: true })
  .filter((file) => /\.mdx?$/.test(file))
  .map((file) => '/RSIM/rsim/' + file.replace(/\.mdx?$/, '') + '/');
assert(files.includes('index.html'), 'Missing documentation homepage');
assert(guides.length > 0, 'No guide sources');
assert.deepEqual(new Set([...routes].filter((path) => path.startsWith('/RSIM/rsim/') && !path.startsWith('/RSIM/rsim/api-reference/'))), new Set(guides));

function route(file) {
  return '/RSIM/' + file.replace(/index\.html$/, '');
}

function* elements(node) {
  if (node.tagName) yield node;
  for (const child of node.childNodes ?? []) yield* elements(child);
}

function attr(node, name) {
  return node.attrs.find((attribute) => attribute.name === name)?.value;
}

function links(container) {
  return [...elements(container)].filter((node) => node.tagName === 'a');
}

for (const file of files) {
  const page = [...elements(parse(readFileSync(new URL(file, dist), 'utf8')))];
  const menu = page.find((node) => node.tagName === 'nav' && attr(node, 'aria-label') === 'Main');
  assert(menu, `${file} has no main navigation`);
  const toggle = [...elements(menu)].find((node) => node.tagName === 'button' && attr(node, 'popovertarget'));
  assert(toggle, `${file} has no mobile menu button`);
  const sidebar = page.find((node) => attr(node, 'id') === attr(toggle, 'popovertarget'));
  assert(sidebar, `${file} has no mobile menu target`);

  const entries = links(sidebar);
  const destinations = new Set(entries.map((link) => attr(link, 'href')));
  for (const path of routes) {
    assert(destinations.has(path), `${file} is missing the navigation link to ${path}`);
  }
  if (file !== '404.html') {
    const current = entries.filter((link) => attr(link, 'aria-current') === 'page');
    assert.deepEqual(current.map((link) => attr(link, 'href')), [route(file)], file);
  }

  if (file === 'index.html') {
    const main = page.find((node) => node.tagName === 'main');
    const index = new Set(links(main).map((link) => attr(link, 'href')));
    for (const path of routes) {
      if (/^\/RSIM\/rsim\/[^/]+\/$/.test(path)) {
        assert(index.has(path), `The homepage is missing the guide ${path}`);
      }
    }
  }
}

console.log(`Checked navigation on ${files.length} pages.`);
