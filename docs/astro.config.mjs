import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import mermaid from 'astro-mermaid';
import starlightLlmsTxt from 'starlight-llms-txt';
import starlightOpenAPI, { createOpenAPISidebarGroup } from 'starlight-openapi';
import { apiReference, sections } from './src/navigation.mjs';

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
      routeMiddleware: './src/api-navigation.ts',
      components: { MarkdownContent: './src/MarkdownContent.astro' },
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
            base: apiReference.slug,
            schema: '.astro/openapi.json',
            sidebar: {
              label: apiReference.label,
              collapsed: true,
              group: rsimApiSidebarGroup,
            },
          },
        ]),
        starlightLlmsTxt({
          projectName: 'rsim',
          description: 'In-memory network digital twin engine for reachability queries, guardrail claims and what-if scenarios.',
          promote: ['rsim/overview*', 'rsim/first-query*', 'rsim/results*', 'rsim/ai-agents*', 'rsim/mcp*', 'rsim/architecture*', 'rsim/assumptions*', 'rsim/cli*'],
        }),
      ],
      sidebar: [
        { label: 'Documentation home', slug: 'index' },
        ...sections.map((section) => section === apiReference ? rsimApiSidebarGroup : section),
      ],
    }),
  ],
});
