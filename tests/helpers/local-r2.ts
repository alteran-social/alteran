import type { R2Bucket, R2GetOptions, R2ObjectBody } from "@cloudflare/workers-types";

// Miniflare's R2 bodies are streams owned by the workerd subprocess. Bun
// throws DataCloneError when application code reads them chunk by chunk, so
// the harness buffers each body once and hands back a locally owned stream.
// Production code reads real R2 streams inside workerd and never sees this.
const STREAM_CHUNK_BYTES = 64 * 1024;

export function withLocalBodies(bucket: R2Bucket): R2Bucket {
  return new Proxy(bucket, {
    get(target, property) {
      if (property === "get") {
        // Forward only the arguments the caller passed: Miniflare serialises
        // the argument list, and an explicit `undefined` fails to clone.
        return async (...argumentsList: [string, R2GetOptions?]) => {
          const object = await target.get(...argumentsList);
          // A failed `onlyIf` precondition returns metadata without a body.
          // Probe with property access: the `in` operator on a Miniflare
          // object reads the body and breaks the later arrayBuffer() call.
          const candidate = object as Partial<R2ObjectBody> | null;
          if (candidate === null || typeof candidate.arrayBuffer !== "function") return object;
          const withBody = candidate as R2ObjectBody;
          return bufferedObject(withBody, new Uint8Array(await withBody.arrayBuffer()));
        };
      }
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

// Only the body accessors are replaced; every other property is read lazily
// from the Miniflare object, because touching some of them eagerly triggers
// the same clone failure. Like a real R2 body, it can be consumed once.
function bufferedObject(object: R2ObjectBody, bytes: Uint8Array): R2ObjectBody {
  let consumed = false;
  const consume = (): Uint8Array => {
    if (consumed) throw new TypeError("R2 object body has already been used");
    consumed = true;
    return bytes;
  };
  let body: ReadableStream<Uint8Array> | undefined;
  let remaining: Uint8Array | undefined;
  const local: Record<PropertyKey, unknown> = {
    get body() {
      // highWaterMark 0 defers pull() until a reader asks, so merely
      // touching `body` does not consume it. The bytes are re-chunked so
      // multi-chunk and mid-stream abort paths still run.
      body ??= new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            remaining ??= consume();
            const chunk = remaining.subarray(0, STREAM_CHUNK_BYTES);
            remaining = remaining.subarray(chunk.byteLength);
            if (chunk.byteLength > 0) controller.enqueue(chunk.slice());
            if (remaining.byteLength === 0) controller.close();
          },
        },
        { highWaterMark: 0 },
      );
      return body;
    },
    get bodyUsed() {
      return consumed;
    },
    arrayBuffer: async () => consume().slice().buffer,
    bytes: async () => consume().slice(),
    text: async () => new TextDecoder().decode(consume()),
    json: async () => JSON.parse(new TextDecoder().decode(consume())),
    blob: async () => new Blob([consume().slice()]),
  };
  return new Proxy(object, {
    get(target, property) {
      if (Object.hasOwn(local, property)) return local[property];
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}
