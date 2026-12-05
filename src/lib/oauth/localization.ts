type LanguagePreference = {
  readonly tag: string;
  readonly quality: number;
  readonly order: number;
};

export function parseAcceptLanguageHeader(header: string | null | undefined): readonly string[] {
  if (!header) return [];
  const preferences: LanguagePreference[] = [];
  const entries = header.split(',');

  for (let index = 0; index < entries.length; index += 1) {
    const parts = entries[index].trim().split(';');
    const rawTag = parts[0]?.trim().toLowerCase() ?? '';
    if (rawTag === '' || rawTag === '*') continue;

    let quality = 1;
    for (let parameterIndex = 1; parameterIndex < parts.length; parameterIndex += 1) {
      const parameter = parts[parameterIndex].trim().toLowerCase();
      if (parameter.startsWith('q=')) {
        const parsedQuality = Number(parameter.slice(2));
        if (Number.isFinite(parsedQuality)) {
          quality = parsedQuality;
        }
      }
    }
    if (quality <= 0) continue;
    preferences.push({ tag: rawTag, quality, order: index });
  }

  preferences.sort((left, right) => {
    if (right.quality !== left.quality) return right.quality - left.quality;
    return left.order - right.order;
  });

  return preferences.map((entry) => entry.tag);
}

export function selectLocalizedText(
  defaultText: string | undefined,
  localizedMap: Readonly<Record<string, string>> | undefined,
  acceptLanguage: string | null | undefined,
  fallback: string,
): string {
  if (localizedMap !== undefined) {
    const loweredEntries = new Map<string, string>();
    for (const [language, text] of Object.entries(localizedMap)) {
      const trimmed = text.trim();
      if (trimmed.length > 0) {
        loweredEntries.set(language.toLowerCase(), trimmed);
      }
    }

    for (const preferred of parseAcceptLanguageHeader(acceptLanguage)) {
      let candidate = preferred;
      while (candidate.length > 0) {
        const matched = loweredEntries.get(candidate);
        if (matched !== undefined) return matched;
        const dashIndex = candidate.lastIndexOf('-');
        if (dashIndex === -1) break;
        candidate = candidate.slice(0, dashIndex);
      }
    }
  }

  if (defaultText !== undefined && defaultText.trim().length > 0) {
    return defaultText.trim();
  }
  return fallback;
}
