export const apiReference = { label: 'REST API reference', slug: 'rsim/api-reference' };

export const sections = [
  {
    label: 'Using rsim',
    items: [
      { label: 'Feature support by platform', slug: 'rsim/feature-support' },
      { label: 'Browser UI', slug: 'rsim/browser-ui' },
      { label: 'CLI', slug: 'rsim/cli' },
      { label: 'Terminal UI', slug: 'rsim/tui' },
      { label: 'What-If', slug: 'rsim/what-if' },
      { label: 'Simulation assumptions and limitations', slug: 'rsim/assumptions' },
    ],
  },
  {
    label: 'Operating rsim',
    items: [
      { label: 'Deployment', slug: 'rsim/deployment' },
      { label: 'Collection', slug: 'rsim/collection' },
      { label: 'Remote collection through SSH jump hosts', slug: 'rsim/remote-collection' },
      { label: 'Snapshot management', slug: 'rsim/snapshot-management' },
    ],
  },
  {
    label: 'Integrations',
    items: [
      { label: 'REST API', slug: 'rsim/rest-api' },
      apiReference,
      { label: 'MCP', slug: 'rsim/mcp' },
      { label: 'AI agents', slug: 'rsim/ai-agents' },
    ],
  },
  {
    label: 'Development',
    items: [
      { label: 'Architecture overview', slug: 'rsim/architecture' },
      { label: 'Crates and build', slug: 'rsim/crates-and-build' },
    ],
  },
];
