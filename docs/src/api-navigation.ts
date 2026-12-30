import { defineRouteMiddleware } from '@astrojs/starlight/route-data';
import { apiReference } from './navigation.mjs';

export const onRequest = defineRouteMiddleware(async (context, next) => {
  // The OpenAPI plugin supplies its links and pagination in post middleware.
  await next();
  const route = context.locals.starlightRoute;
  const group = route.sidebar.find(item => item.label === apiReference.label);
  if (group?.type !== 'group') return;
  const index = group.entries[0];
  if (index?.type !== 'link') return;
  index.label = 'Endpoint index';
  const { pagination } = route;
  for (const key of ['prev', 'next'] as const) {
    const link = pagination[key];
    if (link?.href === index.href || (!route.id.startsWith(apiReference.slug) && link?.href.startsWith(index.href))) {
      pagination[key] = { ...index, label: apiReference.label };
    }
  }

  if (index.isCurrent) {
    // Keep guide readers out of the endpoint-by-endpoint sequence.
    const following = route.sidebar[route.sidebar.indexOf(group) + 1];
    const first = following?.type === 'group' ? following.entries[0] : following;
    pagination.next = first?.type === 'link' ? first : undefined;
    route.toc = undefined;
    route.entry.data.title = apiReference.label;
    for (const item of route.head) {
      if (item.tag === 'title') item.content = item.content?.replace('Overview', apiReference.label);
      if (item.attrs?.property === 'og:title') item.attrs.content = apiReference.label;
    }
  }
});
