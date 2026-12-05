-- The API base of a Git source: rsim-api checks its scheme and its host.

ALTER TABLE github_sources DROP CONSTRAINT github_sources_api_base_check;
