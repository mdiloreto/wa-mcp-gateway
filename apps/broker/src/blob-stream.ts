import {
  GatewayError,
  RPC_BLOB_CHUNK_BYTES,
  encodeBlobChunkFrame,
  type RpcBlobChunkHeader,
} from '@wa-mcp-gateway/core-contracts';

export interface WritableRpcSocket {
  write(chunk: Uint8Array | Buffer): boolean;
  once(event: 'drain', listener: () => void): unknown;
}

interface PendingPull {
  readonly resolve: (result: IteratorResult<Uint8Array>) => void;
  readonly reject: (error: Error) => void;
}

/**
 * Push-driven `AsyncIterable<Uint8Array>` reassembling inbound RPC `blobChunk` frames
 * with strict monotonic sequence numbers, chunk cap, and total byte cap.
 */
export class InboundBlobStreamChannel implements AsyncIterable<Uint8Array> {
  public readonly streamId: string;
  private readonly maxTotalBytes: number;
  private readonly queue: Uint8Array[] = [];
  private readonly waiters: PendingPull[] = [];
  private expectedSeq = 0;
  private totalBytes = 0;
  private ended = false;
  private failure: Error | null = null;

  public constructor(streamId: string, maxTotalBytes: number) {
    this.streamId = streamId;
    this.maxTotalBytes = maxTotalBytes;
  }

  public isDone(): boolean {
    return this.ended || this.failure !== null;
  }

  public pushChunk(header: RpcBlobChunkHeader, data: Uint8Array): void {
    if (this.failure !== null) {
      return;
    }
    if (this.ended) {
      this.abort(
        new GatewayError(
          'ERR_VALIDATION',
          `Received chunk after final frame on stream ${this.streamId}`,
        ),
      );
      return;
    }
    if (header.seq !== this.expectedSeq) {
      this.abort(
        new GatewayError(
          'ERR_VALIDATION',
          `Out-of-order blobStream chunk seq=${header.seq}, expected ${this.expectedSeq}`,
        ),
      );
      return;
    }
    if (data.byteLength > RPC_BLOB_CHUNK_BYTES) {
      this.abort(
        new GatewayError('ERR_PAYLOAD_TOO_LARGE', 'RPC blobStream chunk exceeds 64 KiB cap'),
      );
      return;
    }
    if (this.totalBytes + data.byteLength > this.maxTotalBytes) {
      this.abort(
        new GatewayError(
          'ERR_MEDIA_TOO_LARGE',
          `Inbound media stream exceeds ${this.maxTotalBytes} byte cap`,
        ),
      );
      return;
    }

    this.expectedSeq += 1;
    this.totalBytes += data.byteLength;

    if (data.byteLength > 0) {
      const waiter = this.waiters.shift();
      if (waiter !== undefined) {
        waiter.resolve({ value: data, done: false });
      } else {
        this.queue.push(data);
      }
    }

    if (header.final) {
      this.ended = true;
      while (this.waiters.length > 0) {
        const waiter = this.waiters.shift();
        waiter?.resolve({ value: undefined, done: true });
      }
    }
  }

  public abort(error: Error): void {
    if (this.failure !== null || this.ended) {
      return;
    }
    this.failure = error;
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift();
      waiter?.reject(error);
    }
  }

  public [Symbol.asyncIterator](): AsyncIterator<Uint8Array> {
    return {
      next: (): Promise<IteratorResult<Uint8Array>> => {
        const buffered = this.queue.shift();
        if (buffered !== undefined) {
          return Promise.resolve({ value: buffered, done: false });
        }
        if (this.failure !== null) {
          return Promise.reject(this.failure);
        }
        if (this.ended) {
          return Promise.resolve({ value: undefined, done: true });
        }
        return new Promise<IteratorResult<Uint8Array>>((resolve, reject) => {
          this.waiters.push({ resolve, reject });
        });
      },
    };
  }
}

async function writeFrameWithBackpressure(socket: WritableRpcSocket, frame: Buffer): Promise<void> {
  if (!socket.write(frame)) {
    await new Promise<void>((resolve) => {
      socket.once('drain', resolve);
    });
  }
}

/**
 * Streams an `AsyncIterable<Uint8Array>` as <= 64 KiB `blobChunk` RPC frames with backpressure.
 */
export async function writeBlobStreamChunks(
  socket: WritableRpcSocket,
  streamId: string,
  source: AsyncIterable<Uint8Array>,
): Promise<void> {
  let seq = 0;
  let pendingSlice: Uint8Array | null = null;

  const flushSlice = async (slice: Uint8Array, isFinal: boolean): Promise<void> => {
    const frame = encodeBlobChunkFrame({
      header: {
        streamId,
        seq,
        final: isFinal,
        byteLength: slice.byteLength,
      },
      data: slice,
    });
    seq += 1;
    await writeFrameWithBackpressure(socket, frame);
  };

  for await (const rawChunk of source) {
    const chunk = rawChunk instanceof Uint8Array ? rawChunk : new Uint8Array(rawChunk);
    for (let offset = 0; offset < chunk.byteLength; offset += RPC_BLOB_CHUNK_BYTES) {
      const slice = chunk.subarray(
        offset,
        Math.min(offset + RPC_BLOB_CHUNK_BYTES, chunk.byteLength),
      );
      if (pendingSlice !== null) {
        await flushSlice(pendingSlice, false);
      }
      pendingSlice = slice;
    }
  }

  if (pendingSlice !== null) {
    await flushSlice(pendingSlice, true);
  } else {
    await flushSlice(new Uint8Array(0), true);
  }
}
