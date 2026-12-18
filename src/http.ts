// Release abandoned HTTP bodies without waiting for a stalled transport or masking the policy error.
export function discard(stream: { cancel(): Promise<void> } | null) {
  void stream?.cancel().catch(() => {});
}

/** Enforce the cap again on decoded bytes. A missing or inaccurate Content-Length cannot bypass it. */
export async function readBody(response: Response, maxBytes: number, over: (declared?: number) => Error, progress?: () => void) {
  const declared = Number(response.headers.get('content-length'));
  if (declared > maxBytes) {
    discard(response.body);
    throw over(declared);
  }
  if (!response.body) {
    const body = Buffer.from(await response.arrayBuffer());
    if (body.length > maxBytes) throw over();
    return body;
  }
  const reader = response.body.getReader(), chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value.byteLength) continue;
      total += value.byteLength;
      if (total > maxBytes) throw over();
      progress?.();
      chunks.push(value);
    }
  } catch (error) {
    discard(reader);
    throw error;
  } finally { reader.releaseLock(); }
  return Buffer.concat(chunks, total);
}
