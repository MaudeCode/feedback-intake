export async function readBoundedBody(
  source: Pick<Body, "body">,
  maxBytes: number,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const reader = source.body?.getReader();
  if (!reader) return new Uint8Array(0);
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

export function parseJsonBody(raw: Uint8Array<ArrayBuffer>, allowEmpty = false) {
  try {
    const value: unknown =
      allowEmpty && raw.length === 0 ? {} : JSON.parse(new TextDecoder().decode(raw));
    return { ok: true, value, raw } as const;
  } catch {
    return { ok: false, reason: "invalid_json" } as const;
  }
}

export async function readBoundedJson(
  source: Pick<Body, "body">,
  maxBytes: number,
  options?: { allowEmpty?: boolean },
) {
  const raw = await readBoundedBody(source, maxBytes);
  if (raw === null) return { ok: false, reason: "too_large" } as const;
  return parseJsonBody(raw, options?.allowEmpty);
}
