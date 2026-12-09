import { randomUUID } from "node:crypto";
import {
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import type { PresignResponse } from "@mono/auth";
import { AppError } from "./errors.js";
import { MESSAGES } from "./messages.js";

export type PresignerOptions = {
  bucket: string;
  region: string;
  /** S3-compatible endpoint, e.g. MinIO in local dev. */
  endpoint?: string;
  forcePathStyle?: boolean;
  /** Defaults to the AWS SDK credential chain. */
  credentials?: { accessKeyId: string; secretAccessKey: string };
  /** Default 300 (5 minutes). */
  expiresInSeconds?: number;
  /** Default "uploads". */
  keyPrefix?: string;
};

export type DownloadRequest = {
  key: string;
  filename: string;
  expiresInSeconds?: number;
};

export type ObjectStat = { size: number; contentType: string };

/** Drops characters that could break out of the quoted Content-Disposition filename. */
function dispositionName(filename: string): string {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: stripping control characters is the point
  return filename.replace(/["\\\x00-\x1f\x7f]/g, "");
}

function isNotFound(error: unknown): boolean {
  const e = error as { name?: string; $metadata?: { httpStatusCode?: number } } | null;
  return e?.name === "NotFound" || e?.$metadata?.httpStatusCode === 404;
}

export type PresignRequest = {
  filename: string;
  contentType: string;
  size: number;
  maxBytes: number;
  allowedTypes: readonly string[];
};

/** Keeps a filename to one safe path segment of at most 100 characters. */
function sanitize(filename: string): string {
  const safe = filename
    .replace(/[^A-Za-z0-9._-]/g, "_")
    .replace(/_+/g, "_")
    .slice(0, 100);
  return safe || "file";
}

/**
 * Presigned S3 PUT for browser → storage uploads. Content-Type and the exact
 * Content-Length are signed, so storage itself rejects any other type or size.
 * PUT, not a POST policy: S3-compatible stores such as Backblaze B2 do not
 * support browser POST uploads. The returned `upload_uuid` is part of the key;
 * the app's commit endpoint maps it back to `s3_key`.
 */
export function createPresigner(opts: PresignerOptions) {
  const s3 = new S3Client({
    region: opts.region,
    endpoint: opts.endpoint,
    forcePathStyle: opts.forcePathStyle,
    credentials: opts.credentials,
    // The SDK's default adds x-amz-checksum-* / x-amz-sdk-checksum-algorithm to presigned
    // URLs, which a browser cannot satisfy and S3-compatible stores may reject.
    requestChecksumCalculation: "WHEN_REQUIRED",
  });
  const prefix = opts.keyPrefix ?? "uploads";
  const expires = opts.expiresInSeconds ?? 300;

  return {
    async presign(p: PresignRequest): Promise<PresignResponse> {
      if (p.size <= 0 || p.size > p.maxBytes) throw new AppError(422, MESSAGES.fileTooLarge);
      if (!p.allowedTypes.includes(p.contentType)) {
        throw new AppError(422, MESSAGES.fileTypeNotAllowed);
      }
      const uploadUuid = randomUUID();
      const key = `${prefix}/${uploadUuid}/${sanitize(p.filename)}`;
      const url = await getSignedUrl(
        s3,
        new PutObjectCommand({
          Bucket: opts.bucket,
          Key: key,
          ContentType: p.contentType,
          ContentLength: p.size,
        }),
        { expiresIn: expires, signableHeaders: new Set(["content-type", "content-length"]) }
      );
      return { upload_uuid: uploadUuid, s3_key: key, presign_url: url };
    },

    async presignDownload(p: DownloadRequest): Promise<{ url: string; expires_in: number }> {
      const expiresIn = p.expiresInSeconds ?? expires;
      const url = await getSignedUrl(
        s3,
        new GetObjectCommand({
          Bucket: opts.bucket,
          Key: p.key,
          ResponseContentDisposition: `attachment; filename="${dispositionName(p.filename)}"`,
        }),
        { expiresIn }
      );
      return { url, expires_in: expiresIn };
    },

    /** Size and content type of a stored object, or null when it does not exist. */
    async stat(key: string): Promise<ObjectStat | null> {
      try {
        const head = await s3.send(new HeadObjectCommand({ Bucket: opts.bucket, Key: key }));
        return {
          size: head.ContentLength ?? 0,
          contentType: head.ContentType ?? "application/octet-stream",
        };
      } catch (error) {
        if (isNotFound(error)) return null;
        throw error;
      }
    },
  };
}
