import { normalizeLexiconMethod } from './privileged-method';

export const SPACE_PROTECTED_METHOD_PREFIXES: readonly string[] = [
  'com.atproto.space.',
  'com.atproto.memberspace.',
  'com.atproto.managedspace.',
] as const;

export function isProtectedSpaceMethod(lexiconMethod: string): boolean {
  const normalized = normalizeLexiconMethod(lexiconMethod);
  return SPACE_PROTECTED_METHOD_PREFIXES.some((prefix) =>
    normalized.startsWith(prefix)
  );
}
