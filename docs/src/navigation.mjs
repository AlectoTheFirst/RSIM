export const apiReference = { label: 'API reference', slug: 'rsim/api-reference' };

export const sections = [
  {
    label: 'Getting started',
    items: [
      { label: 'Introduction', slug: 'rsim/overview' },
      { label: 'Installation', slug: 'rsim/installation' },
      { label: 'Authentication and access', slug: 'rsim/authentication' },
      { label: 'Run your first query', slug: 'rsim/first-query' },
      { label: 'Understand the results', slug: 'rsim/results' },
    ],
  },
  {
    label: 'Using rsim',
    items: [
      { label: 'Browser UI', slug: 'rsim/browser-ui' },
      { label: 'Command line', slug: 'rsim/cli' },
      { label: 'Terminal UI', slug: 'rsim/tui' },
      { label: 'What-if scenarios', slug: 'rsim/what-if' },
    ],
  },
  {
    label: 'Operations',
    items: [
      { label: 'Deployment', slug: 'rsim/deployment' },
      { label: 'Device collection', slug: 'rsim/collection' },
      { label: 'SSH jump hosts', slug: 'rsim/remote-collection' },
      { label: 'Snapshot management', slug: 'rsim/snapshot-management' },
    ],
  },
  {
    label: 'Integrations',
    items: [
      { label: 'REST API guide', slug: 'rsim/rest-api' },
      { label: 'MCP server', slug: 'rsim/mcp' },
      { label: 'AI agents', slug: 'rsim/ai-agents' },
    ],
  },
  apiReference,
  {
    label: 'Reference',
    items: [
      { label: 'Platform support', slug: 'rsim/feature-support' },
      { label: 'Simulation assumptions and limitations', slug: 'rsim/assumptions' },
    ],
  },
  {
    label: 'Development',
    items: [
      { label: 'Architecture', slug: 'rsim/architecture' },
      { label: 'Building and testing', slug: 'rsim/crates-and-build' },
    ],
  },
];
