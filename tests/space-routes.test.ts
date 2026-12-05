import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const EXPECTED_SPACE_METHODS = [
  'com.atproto.space.applyWrites',
  'com.atproto.space.authorizeSpaceSync',
  'com.atproto.space.clearRecords',
  'com.atproto.space.createRecord',
  'com.atproto.space.createSpace',
  'com.atproto.space.deleteRecord',
  'com.atproto.space.deleteSpace',
  'com.atproto.space.exportSpaceMeta',
  'com.atproto.space.getBlob',
  'com.atproto.space.getDelegationToken',
  'com.atproto.space.getLatestCommit',
  'com.atproto.space.getRecord',
  'com.atproto.space.getRepo',
  'com.atproto.space.getSpace',
  'com.atproto.space.importRepo',
  'com.atproto.space.importSpaceMeta',
  'com.atproto.space.listBlobs',
  'com.atproto.space.listRecords',
  'com.atproto.space.listRepoOps',
  'com.atproto.space.listSpaces',
  'com.atproto.space.listWriters',
  'com.atproto.space.notifyCredentialsRevoked',
  'com.atproto.space.notifyRepoUpdate',
  'com.atproto.space.putRecord',
  'com.atproto.space.removeWriter',
  'com.atproto.space.updateSpace',
  'com.atproto.memberspace.listMembers',
  'com.atproto.memberspace.putMembers',
  'com.atproto.memberspace.removeMembers',
] as const;

describe('space XRPC route registration in index.js', () => {
  it('registers all 29 space and memberspace routes in CORE_ROUTES before /xrpc/[...nsid]', () => {
    const integrationSource = readFileSync(join(process.cwd(), 'index.js'), 'utf8');
    const coreRoutesMatch = integrationSource.match(
      /const CORE_ROUTES = \[([\s\S]*?)\];/,
    );
    expect(coreRoutesMatch).not.toBeNull();
    const coreRoutesBlock = coreRoutesMatch?.[1] ?? '';

    const routeMatches = [
      ...coreRoutesBlock.matchAll(
        /pattern:\s*'([^']+)'\s*,\s*entrypoint:\s*'([^']+)'/g,
      ),
    ];
    const routeEntries = routeMatches.map((match) => ({
      pattern: match[1] ?? '',
      entrypoint: match[2] ?? '',
    }));

    const catchallIndex = routeEntries.findIndex(
      (entry) => entry.pattern === '/xrpc/[...nsid]',
    );
    expect(catchallIndex).toBeGreaterThan(0);

    expect(EXPECTED_SPACE_METHODS).toHaveLength(29);
    for (const method of EXPECTED_SPACE_METHODS) {
      const expectedPattern = `/xrpc/${method}`;
      const expectedEntrypoint = `./src/pages/xrpc/${method}.ts`;
      const routeIndex = routeEntries.findIndex(
        (entry) => entry.pattern === expectedPattern,
      );
      expect(routeIndex).toBeGreaterThanOrEqual(0);
      expect(routeIndex).toBeLessThan(catchallIndex);
      expect(routeEntries[routeIndex]?.entrypoint).toBe(expectedEntrypoint);
    }
  });

  it('backs every registered space and memberspace route with an existing prerender=false module', () => {
    for (const method of EXPECTED_SPACE_METHODS) {
      const filePath = join(process.cwd(), 'src', 'pages', 'xrpc', `${method}.ts`);
      expect(existsSync(filePath)).toBe(true);
      const source = readFileSync(filePath, 'utf8');
      expect(source).toMatch(/export\s+const\s+prerender\s*=\s*false\s*;/);
    }
  });
});
