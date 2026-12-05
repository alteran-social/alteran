import {
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
} from 'drizzle-orm/sqlite-core';

export const space_notify_registration = sqliteTable(
  'space_notify_registration',
  {
    space: text('space').notNull(),
    endpoint: text('endpoint').notNull(),
    token: text('token').notNull(),
    expiresAt: text('expires_at').notNull(),
    expiryNotified: integer('expiry_notified', { mode: 'number' })
      .notNull()
      .default(0),
  },
  (table) => [
    primaryKey({ columns: [table.space, table.endpoint, table.token] }),
  ],
);

export const space_notification_retry = sqliteTable(
  'space_notification_retry',
  {
    repo: text('repo').notNull(),
    space: text('space').notNull(),
    repoRev: text('repo_rev').notNull(),
    data: text('data').notNull(),
    attempts: integer('attempts', { mode: 'number' }).notNull(),
    retryAt: integer('retry_at', { mode: 'number' }).notNull(),
    expiresAt: integer('expires_at', { mode: 'number' }).notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.repo, table.space] }),
    index('space_notification_retry_at_idx').on(table.retryAt),
  ],
);

export const space_syncer_notification_retry = sqliteTable(
  'space_syncer_notification_retry',
  {
    space: text('space').notNull(),
    endpoint: text('endpoint').notNull(),
    token: text('token').notNull(),
    noticeJson: text('notice_json').notNull(),
    attempts: integer('attempts', { mode: 'number' }).notNull(),
    retryAt: integer('retry_at', { mode: 'number' }).notNull(),
    expiresAt: integer('expires_at', { mode: 'number' }).notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.space, table.endpoint, table.token] }),
    index('space_syncer_notification_retry_at_idx').on(table.retryAt),
  ],
);

export const space_notification_lease = sqliteTable(
  'space_notification_lease',
  {
    id: integer('id', { mode: 'number' }).primaryKey().notNull(),
    owner: text('owner').notNull(),
    expiresAt: integer('expires_at', { mode: 'number' }).notNull(),
  },
);

export const revoked_space_credential = sqliteTable(
  'revoked_space_credential',
  {
    space: text('space').notNull(),
    jti: text('jti').notNull(),
    expiresAt: integer('expires_at', { mode: 'number' }).notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.space, table.jti] }),
    index('revoked_space_credential_expires_at_idx').on(table.expiresAt),
  ],
);

export const lexicon_cache = sqliteTable('lexicon_cache', {
  nsid: text('nsid').primaryKey().notNull(),
  uri: text('uri'),
  lexiconJson: text('lexicon_json'),
  createdAt: integer('created_at', { mode: 'number' }).notNull(),
  updatedAt: integer('updated_at', { mode: 'number' }).notNull(),
  lastSucceededAt: integer('last_succeeded_at', { mode: 'number' }),
});

export const replay_nonce = sqliteTable(
  'replay_nonce',
  {
    namespace: text('namespace').notNull(),
    issuer: text('issuer').notNull(),
    jti: text('jti').notNull(),
    expiresAt: integer('expires_at', { mode: 'number' }).notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.namespace, table.issuer, table.jti] }),
    index('replay_nonce_expires_at_idx').on(table.expiresAt),
  ],
);

export const space_import_staging = sqliteTable(
  'space_import_staging',
  {
    importId: text('import_id').notNull(),
    uri: text('uri').notNull(),
    space: text('space').notNull(),
    collection: text('collection').notNull(),
    rkey: text('rkey').notNull(),
    cid: text('cid').notNull(),
    value: text('value').notNull(),
    createdAt: integer('created_at', { mode: 'number' }).notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.importId, table.uri] }),
    index('space_import_staging_created_idx').on(table.createdAt),
  ],
);

export const space_import_blob_staging = sqliteTable(
  'space_import_blob_staging',
  {
    importId: text('import_id').notNull(),
    did: text('did').notNull(),
    blobCid: text('blob_cid').notNull(),
    recordUri: text('record_uri').notNull(),
    blobKey: text('blob_key').notNull(),
    space: text('space').notNull(),
    createdAt: integer('created_at', { mode: 'number' }).notNull(),
  },
  (table) => [
    primaryKey({
      columns: [table.importId, table.did, table.blobCid, table.recordUri],
    }),
  ],
);

export const blob_tombstone = sqliteTable(
  'blob_tombstone',
  {
    key: text('key').primaryKey().notNull(),
    deletedAt: integer('deleted_at', { mode: 'number' }).notNull(),
  },
  (table) => [index('blob_tombstone_deleted_at_idx').on(table.deletedAt)],
);

export type SpaceNotifyRegistrationRow =
  typeof space_notify_registration.$inferSelect;
export type SpaceNotificationRetryRow =
  typeof space_notification_retry.$inferSelect;
export type SpaceSyncerNotificationRetryRow =
  typeof space_syncer_notification_retry.$inferSelect;
export type SpaceNotificationLeaseRow =
  typeof space_notification_lease.$inferSelect;
export type RevokedSpaceCredentialRow =
  typeof revoked_space_credential.$inferSelect;
export type LexiconCacheRow = typeof lexicon_cache.$inferSelect;
export type ReplayNonceRow = typeof replay_nonce.$inferSelect;
export type SpaceImportStagingRow = typeof space_import_staging.$inferSelect;
export type SpaceImportBlobStagingRow =
  typeof space_import_blob_staging.$inferSelect;
export type BlobTombstoneRow = typeof blob_tombstone.$inferSelect;
