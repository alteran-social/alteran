import {
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
  uniqueIndex,
} from 'drizzle-orm/sqlite-core';

// All binary payloads (DRISL records, LtHash accumulators, 32B digests) are
// stored as base64 text to stay consistent with Alteran's D1 convention while
// keeping 1 MiB DRISL payloads (~1.33 MiB base64) below D1's 2 MB row ceiling.

export const space = sqliteTable(
  'space',
  {
    uri: text('uri').primaryKey().notNull(),
    type: text('type').notNull(),
    spaceRev: text('space_rev'),
    createdAt: text('created_at').notNull(),
    deletedAt: text('deleted_at'),
  },
  (table) => [
    index('space_deleted_type_uri_idx').on(
      table.deletedAt,
      table.type,
      table.uri,
    ),
  ],
);

export const space_policy = sqliteTable('space_policy', {
  uri: text('uri').primaryKey().notNull(),
  policyJson: text('policy_json').notNull(),
});

export const memberspace_member = sqliteTable(
  'memberspace_member',
  {
    space: text('space').notNull(),
    did: text('did').notNull(),
    read: integer('read', { mode: 'number' }).notNull(),
    write: integer('write', { mode: 'number' }).notNull(),
  },
  (table) => [primaryKey({ columns: [table.space, table.did] })],
);

export const space_repo = sqliteTable('space_repo', {
  space: text('space').primaryKey().notNull(),
  setHash: text('set_hash'),
  rev: text('rev'),
  emptiedAt: integer('emptied_at', { mode: 'number' }),
});

export const space_record = sqliteTable(
  'space_record',
  {
    uri: text('uri').primaryKey().notNull(),
    space: text('space').notNull(),
    collection: text('collection').notNull(),
    rkey: text('rkey').notNull(),
    cid: text('cid').notNull(),
    value: text('value').notNull(),
    repoRev: text('repo_rev').notNull(),
    indexedAt: text('indexed_at').notNull(),
  },
  (table) => [
    uniqueIndex('space_record_path_unique').on(
      table.space,
      table.collection,
      table.rkey,
    ),
  ],
);

export const space_record_blob = sqliteTable(
  'space_record_blob',
  {
    did: text('did').notNull(),
    blobCid: text('blob_cid').notNull(),
    recordUri: text('record_uri').notNull(),
    blobKey: text('blob_key').notNull(),
    space: text('space').notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.did, table.blobCid, table.recordUri] }),
    index('space_record_blob_record_idx').on(table.recordUri),
    index('space_record_blob_space_cid_idx').on(table.space, table.blobCid),
    index('space_record_blob_did_key_idx').on(table.did, table.blobKey),
  ],
);

export const space_record_oplog = sqliteTable(
  'space_record_oplog',
  {
    space: text('space').notNull(),
    rev: text('rev').notNull(),
    operationIndex: integer('operation_index', { mode: 'number' }).notNull(),
    collection: text('collection').notNull(),
    rkey: text('rkey').notNull(),
    cid: text('cid'),
    prev: text('prev'),
  },
  (table) => [
    primaryKey({ columns: [table.space, table.rev, table.operationIndex] }),
  ],
);

export const space_writer = sqliteTable(
  'space_writer',
  {
    space: text('space').notNull(),
    did: text('did').notNull(),
    spaceRev: text('space_rev').notNull(),
    repoRev: text('repo_rev').notNull(),
    data: text('data').notNull(),
    removedAt: text('removed_at'),
  },
  (table) => [
    primaryKey({ columns: [table.space, table.did] }),
    index('space_writer_space_rev_idx').on(table.space, table.spaceRev),
  ],
);

export type SpaceRow = typeof space.$inferSelect;
export type SpacePolicyRow = typeof space_policy.$inferSelect;
export type MemberspaceMemberRow = typeof memberspace_member.$inferSelect;
export type SpaceRepoRow = typeof space_repo.$inferSelect;
export type SpaceRecordRow = typeof space_record.$inferSelect;
export type SpaceRecordBlobRow = typeof space_record_blob.$inferSelect;
export type SpaceRecordOplogRow = typeof space_record_oplog.$inferSelect;
export type SpaceWriterRow = typeof space_writer.$inferSelect;
