import { createPresigner } from "../presign.js";

// Real signing (no mock of the presigner): what storage will check is the URL itself.
const b2 = createPresigner({
  bucket: "project-uploads",
  region: "eu-central-003",
  endpoint: "https://s3.eu-central-003.backblazeb2.com",
  forcePathStyle: true,
  credentials: { accessKeyId: "keyid", secretAccessKey: "secret" },
  keyPrefix: "letterheads",
  expiresInSeconds: 120,
});
const JPEG = { contentType: "image/jpeg", maxBytes: 5_000_000, allowedTypes: ["image/jpeg"] };

describe("createPresigner.presign (PUT)", () => {
  it("signs a PUT to the object key, with no POST policy fields", async () => {
    const res = await b2.presign({ ...JPEG, filename: "kop.jpg", size: 1234 });
    const url = new URL(res.presign_url);
    expect(`${url.origin}${url.pathname}`).toBe(
      `https://s3.eu-central-003.backblazeb2.com/project-uploads/${res.s3_key}`
    );
    expect(res.fields).toBeUndefined();
    expect(url.searchParams.get("X-Amz-Expires")).toBe("120");
  });

  it("binds content type and exact size into the signature", async () => {
    const res = await b2.presign({ ...JPEG, filename: "kop.jpg", size: 1234 });
    const signed = new URL(res.presign_url).searchParams.get("X-Amz-SignedHeaders")?.split(";");
    expect(signed).toEqual(expect.arrayContaining(["content-length", "content-type", "host"]));
  });

  it("adds no SDK checksum parameters that S3-compatible storage (B2) rejects", async () => {
    const res = await b2.presign({ ...JPEG, filename: "kop.jpg", size: 1234 });
    const keys = [...new URL(res.presign_url).searchParams.keys()].map((k) => k.toLowerCase());
    expect(keys.filter((k) => k.includes("checksum"))).toEqual([]);
  });
});
