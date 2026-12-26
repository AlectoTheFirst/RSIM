import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import mermaid from 'astro-mermaid';
import starlightLlmsTxt from 'starlight-llms-txt';
import starlightOpenAPI, { createOpenAPISidebarGroup } from 'starlight-openapi';

const rsimApiSidebarGroup = createOpenAPISidebarGroup();

export default defineConfig({
  site: 'https://alectothefirst.github.io',
  base: '/RSIM',
  integrations: [
    mermaid({
      autoTheme: true,
      enableLog: false,
    }),
    starlight({
      title: 'rsim',
      description: 'In-memory network digital twin engine built from collected device configs and operational state.',
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/AlectoTheFirst/RSIM',
        },
      ],
      editLink: {
        baseUrl: 'https://github.com/AlectoTheFirst/RSIM/edit/main/docs/',
      },
      customCss: ['./src/styles/custom.css'],
      head: [
        {
          tag: 'link',
          attrs: {
            rel: 'describedby',
            href: '/RSIM/llms.txt',
          },
        },
        {
          tag: 'meta',
          attrs: {
            property: 'og:image',
            content: 'https://alectothefirst.github.io/RSIM/rsim-banner1.png',
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'twitter:image',
            content: 'https://alectothefirst.github.io/RSIM/rsim-banner1.png',
          },
        },
      ],
      plugins: [
        starlightOpenAPI([
          {
            base: 'rsim/api-reference',
            schema: '.astro/openapi.json',
            sidebar: {
              label: 'REST API reference',
              collapsed: true,
              group: rsimApiSidebarGroup,
            },
          },
        ]),
        starlightLlmsTxt({
          projectName: 'rsim',
          description: 'In-memory network digital twin engine for reachability queries, guardrail claims and what-if scenarios.',
          promote: ['rsim/overview*', 'rsim/architecture*', 'rsim/assumptions*', 'rsim/cli*'],
        }),
      ],
      sidebar: [
        {
          label: 'rsim',
          items: [
            { label: 'Overview', slug: 'rsim/overview' },
            { label: 'Architecture', slug: 'rsim/architecture' },
            { label: 'Crates and build', slug: 'rsim/crates-and-build' },
            { label: 'Collection', slug: 'rsim/collection' },
            { label: 'CLI', slug: 'rsim/cli' },
            { label: 'MCP server', slug: 'rsim/mcp' },
            { label: 'What-if scenarios', slug: 'rsim/what-if' },
            { label: 'Decisions and assumptions', slug: 'rsim/assumptions' },
            { label: 'REST API', slug: 'rsim/rest-api' },
            { label: 'Browser UI', slug: 'rsim/browser-ui' },
            { label: 'Terminal client', slug: 'rsim/tui' },
            { label: 'Deployment', slug: 'rsim/deployment' },
            { label: 'Operations and recovery', slug: 'rsim/recovery' },
            rsimApiSidebarGroup,
          ],
        },
      ],
    }),
  ],
});
