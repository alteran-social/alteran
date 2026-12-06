CREATE TABLE `blob_tombstone` (
	`key` text PRIMARY KEY NOT NULL,
	`deleted_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `blob_tombstone_deleted_at_idx` ON `blob_tombstone` (`deleted_at`);--> statement-breakpoint
CREATE TABLE `lexicon_cache` (
	`nsid` text PRIMARY KEY NOT NULL,
	`uri` text,
	`lexicon_json` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`last_succeeded_at` integer
);
--> statement-breakpoint
CREATE TABLE `memberspace_member` (
	`space` text NOT NULL,
	`did` text NOT NULL,
	`read` integer NOT NULL,
	`write` integer NOT NULL,
	PRIMARY KEY(`space`, `did`)
);
--> statement-breakpoint
DROP TABLE IF EXISTS `rate_limit`;--> statement-breakpoint
CREATE TABLE `rate_limit` (
	`bucket` text NOT NULL,
	`key` text NOT NULL,
	`window_start` integer NOT NULL,
	`count` integer NOT NULL,
	PRIMARY KEY(`bucket`, `key`, `window_start`)
);
--> statement-breakpoint
CREATE INDEX `rate_limit_window_start_idx` ON `rate_limit` (`window_start`);--> statement-breakpoint
CREATE TABLE `replay_nonce` (
	`namespace` text NOT NULL,
	`issuer` text NOT NULL,
	`jti` text NOT NULL,
	`expires_at` integer NOT NULL,
	PRIMARY KEY(`namespace`, `issuer`, `jti`)
);
--> statement-breakpoint
CREATE INDEX `replay_nonce_expires_at_idx` ON `replay_nonce` (`expires_at`);--> statement-breakpoint
CREATE TABLE `revoked_space_credential` (
	`space` text NOT NULL,
	`jti` text NOT NULL,
	`expires_at` integer NOT NULL,
	PRIMARY KEY(`space`, `jti`)
);
--> statement-breakpoint
CREATE INDEX `revoked_space_credential_expires_at_idx` ON `revoked_space_credential` (`expires_at`);--> statement-breakpoint
CREATE TABLE `space` (
	`uri` text PRIMARY KEY NOT NULL,
	`type` text NOT NULL,
	`space_rev` text,
	`created_at` text NOT NULL,
	`deleted_at` text
);
--> statement-breakpoint
CREATE INDEX `space_deleted_type_uri_idx` ON `space` (`deleted_at`,`type`,`uri`);--> statement-breakpoint
CREATE TABLE `space_import_blob_staging` (
	`import_id` text NOT NULL,
	`did` text NOT NULL,
	`blob_cid` text NOT NULL,
	`record_uri` text NOT NULL,
	`blob_key` text NOT NULL,
	`space` text NOT NULL,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`import_id`, `did`, `blob_cid`, `record_uri`)
);
--> statement-breakpoint
CREATE TABLE `space_import_staging` (
	`import_id` text NOT NULL,
	`uri` text NOT NULL,
	`space` text NOT NULL,
	`collection` text NOT NULL,
	`rkey` text NOT NULL,
	`cid` text NOT NULL,
	`value` text NOT NULL,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`import_id`, `uri`)
);
--> statement-breakpoint
CREATE INDEX `space_import_staging_created_idx` ON `space_import_staging` (`created_at`);--> statement-breakpoint
CREATE TABLE `space_notification_lease` (
	`id` integer PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
INSERT OR IGNORE INTO `space_notification_lease` (`id`, `owner`, `expires_at`) VALUES (1, '', 0);
--> statement-breakpoint
CREATE TABLE `space_notification_retry` (
	`repo` text NOT NULL,
	`space` text NOT NULL,
	`repo_rev` text NOT NULL,
	`data` text NOT NULL,
	`attempts` integer NOT NULL,
	`retry_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	PRIMARY KEY(`repo`, `space`)
);
--> statement-breakpoint
CREATE INDEX `space_notification_retry_at_idx` ON `space_notification_retry` (`retry_at`);--> statement-breakpoint
CREATE TABLE `space_notify_registration` (
	`space` text NOT NULL,
	`endpoint` text NOT NULL,
	`token` text NOT NULL,
	`expires_at` text NOT NULL,
	`expiry_notified` integer DEFAULT 0 NOT NULL,
	PRIMARY KEY(`space`, `endpoint`, `token`)
);
--> statement-breakpoint
CREATE TABLE `space_policy` (
	`uri` text PRIMARY KEY NOT NULL,
	`policy_json` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `space_record` (
	`uri` text PRIMARY KEY NOT NULL,
	`space` text NOT NULL,
	`collection` text NOT NULL,
	`rkey` text NOT NULL,
	`cid` text NOT NULL,
	`value` text NOT NULL,
	`repo_rev` text NOT NULL,
	`indexed_at` text NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `space_record_path_unique` ON `space_record` (`space`,`collection`,`rkey`);--> statement-breakpoint
CREATE TABLE `space_record_blob` (
	`did` text NOT NULL,
	`blob_cid` text NOT NULL,
	`record_uri` text NOT NULL,
	`blob_key` text NOT NULL,
	`space` text NOT NULL,
	PRIMARY KEY(`did`, `blob_cid`, `record_uri`)
);
--> statement-breakpoint
CREATE INDEX `space_record_blob_record_idx` ON `space_record_blob` (`record_uri`);--> statement-breakpoint
CREATE INDEX `space_record_blob_space_cid_idx` ON `space_record_blob` (`space`,`blob_cid`);--> statement-breakpoint
CREATE INDEX `space_record_blob_did_key_idx` ON `space_record_blob` (`did`,`blob_key`);--> statement-breakpoint
CREATE TABLE `space_record_oplog` (
	`space` text NOT NULL,
	`rev` text NOT NULL,
	`operation_index` integer NOT NULL,
	`collection` text NOT NULL,
	`rkey` text NOT NULL,
	`cid` text,
	`prev` text,
	PRIMARY KEY(`space`, `rev`, `operation_index`)
);
--> statement-breakpoint
CREATE TABLE `space_repo` (
	`space` text PRIMARY KEY NOT NULL,
	`set_hash` text,
	`rev` text,
	`emptied_at` integer
);
--> statement-breakpoint
CREATE TABLE `space_syncer_notification_retry` (
	`space` text NOT NULL,
	`endpoint` text NOT NULL,
	`token` text NOT NULL,
	`notice_json` text NOT NULL,
	`attempts` integer NOT NULL,
	`retry_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	PRIMARY KEY(`space`, `endpoint`, `token`)
);
--> statement-breakpoint
CREATE INDEX `space_syncer_notification_retry_at_idx` ON `space_syncer_notification_retry` (`retry_at`);--> statement-breakpoint
CREATE TABLE `space_writer` (
	`space` text NOT NULL,
	`did` text NOT NULL,
	`space_rev` text NOT NULL,
	`repo_rev` text NOT NULL,
	`data` text NOT NULL,
	`removed_at` text,
	PRIMARY KEY(`space`, `did`)
);
--> statement-breakpoint
CREATE INDEX `space_writer_space_rev_idx` ON `space_writer` (`space`,`space_rev`);--> statement-breakpoint
ALTER TABLE `blob` ADD `public_eligible` integer DEFAULT 1 NOT NULL;