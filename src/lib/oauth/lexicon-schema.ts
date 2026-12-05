import {
  type NsidString,
  isValidLanguage,
  isValidNsid,
  isValidRecordKey,
} from '@atproto/syntax';
import type { PermissionSetDefinition, PermissionSetEntry } from './permission-set';

export type SpaceLexiconDefinition = {
  readonly type: 'space';
  readonly key: string;
  readonly collections: readonly NsidString[];
  readonly title?: string;
  readonly 'title:lang'?: Readonly<Record<string, string>>;
  readonly description?: string;
};

export type SpaceLexiconDocument = {
  readonly lexicon: 1;
  readonly id: NsidString;
  readonly defs: {
    readonly main: SpaceLexiconDefinition;
  };
};

export type PermissionSetLexiconDocument = {
  readonly lexicon: 1;
  readonly id: NsidString;
  readonly defs: {
    readonly main: PermissionSetDefinition;
  };
};

export type SupportedLexiconDocument =
  | SpaceLexiconDocument
  | PermissionSetLexiconDocument;

export type LexiconResolutionError = Error & {
  readonly code: 'LexiconResolutionError';
  readonly nsid: string;
};

export const LEXICON_SCHEMA_COLLECTION = 'com.atproto.lexicon.schema';

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

export function createLexiconResolutionError(
  nsid: string,
  message: string,
  cause?: unknown,
): LexiconResolutionError {
  const error = new Error(message, cause !== undefined ? { cause } : undefined);
  error.name = 'LexiconResolutionError';
  return Object.assign(error, {
    code: 'LexiconResolutionError' as const,
    nsid,
  });
}

export function isLexiconResolutionError(
  error: unknown,
): error is LexiconResolutionError {
  return (
    error instanceof Error &&
    'code' in error &&
    (error as { readonly code?: unknown }).code === 'LexiconResolutionError' &&
    'nsid' in error &&
    typeof (error as { readonly nsid?: unknown }).nsid === 'string'
  );
}

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isValidLexiconKeyType(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  if (value === 'any' || value === 'nsid' || value === 'tid') return true;
  if (value.startsWith('literal:')) {
    return isValidRecordKey(value.slice('literal:'.length));
  }
  return false;
}

function parseLanguageDictionary(
  value: unknown,
): Readonly<Record<string, string>> | null {
  if (!isPlainRecord(value)) return null;
  const output: Record<string, string> = Object.create(null);
  for (const [language, localizedText] of Object.entries(value)) {
    if (FORBIDDEN_KEYS.has(language)) return null;
    if (!isValidLanguage(language) || typeof localizedText !== 'string') {
      return null;
    }
    output[language] = localizedText;
  }
  return output;
}

export function parseLexiconDocument(
  rawDocument: unknown,
  expectedNsid: NsidString,
  options: { readonly requireRecordType?: boolean } = {},
): SupportedLexiconDocument | null {
  if (!isPlainRecord(rawDocument)) return null;
  if (
    options.requireRecordType &&
    rawDocument.$type !== LEXICON_SCHEMA_COLLECTION
  ) {
    return null;
  }
  if (rawDocument.lexicon !== 1) return null;
  if (rawDocument.id !== expectedNsid) return null;
  if (!isPlainRecord(rawDocument.defs) || !isPlainRecord(rawDocument.defs.main)) {
    return null;
  }

  const main = rawDocument.defs.main;
  if (main.type === 'space') {
    const parsedSpace = parseSpaceLexiconDefinition(main);
    if (parsedSpace === null) return null;
    return { lexicon: 1, id: expectedNsid, defs: { main: parsedSpace } };
  }
  if (main.type === 'permission-set') {
    const parsedPermissionSet = parsePermissionSetLexiconDefinition(main);
    if (parsedPermissionSet === null) return null;
    return { lexicon: 1, id: expectedNsid, defs: { main: parsedPermissionSet } };
  }
  return null;
}

function parseSpaceLexiconDefinition(
  main: Record<string, unknown>,
): SpaceLexiconDefinition | null {
  if (!isValidLexiconKeyType(main.key)) return null;
  if (!Array.isArray(main.collections)) return null;

  const collections: NsidString[] = [];
  for (const collection of main.collections) {
    // Space declarations must only list concrete NSIDs (never '*').
    if (typeof collection !== 'string' || !isValidNsid(collection)) {
      return null;
    }
    collections.push(collection);
  }

  if (
    main.title !== undefined &&
    (typeof main.title !== 'string' || main.title.length === 0 || main.title.length > 64)
  ) {
    return null;
  }
  const localizedTitle =
    main['title:lang'] === undefined ? undefined : parseLanguageDictionary(main['title:lang']);
  if (localizedTitle === null) return null;
  if (main.description !== undefined && typeof main.description !== 'string') {
    return null;
  }

  return {
    type: 'space',
    key: main.key,
    collections,
    ...(main.title !== undefined ? { title: main.title } : {}),
    ...(localizedTitle !== undefined ? { 'title:lang': localizedTitle } : {}),
    ...(main.description !== undefined ? { description: main.description } : {}),
  };
}

function parsePermissionSetLexiconDefinition(
  main: Record<string, unknown>,
): PermissionSetDefinition | null {
  if (!Array.isArray(main.permissions)) return null;

  const permissions: PermissionSetEntry[] = [];
  for (const rawEntry of main.permissions) {
    if (!isPlainRecord(rawEntry) || rawEntry.type !== 'permission') return null;
    if (typeof rawEntry.resource !== 'string' || rawEntry.resource.length === 0) {
      return null;
    }
    permissions.push(rawEntry as PermissionSetEntry);
  }

  if (main.title !== undefined && typeof main.title !== 'string') return null;
  const localizedTitle =
    main['title:lang'] === undefined ? undefined : parseLanguageDictionary(main['title:lang']);
  if (localizedTitle === null) return null;
  if (main.detail !== undefined && typeof main.detail !== 'string') return null;
  const localizedDetail =
    main['detail:lang'] === undefined ? undefined : parseLanguageDictionary(main['detail:lang']);
  if (localizedDetail === null) return null;
  if (main.description !== undefined && typeof main.description !== 'string') return null;

  return {
    type: 'permission-set',
    permissions,
    ...(main.title !== undefined ? { title: main.title } : {}),
    ...(localizedTitle !== undefined ? { 'title:lang': localizedTitle } : {}),
    ...(main.detail !== undefined ? { detail: main.detail } : {}),
    ...(localizedDetail !== undefined ? { 'detail:lang': localizedDetail } : {}),
    ...(main.description !== undefined ? { description: main.description } : {}),
  };
}
