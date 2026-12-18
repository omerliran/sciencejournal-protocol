import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { lookAt } from "./fileset-screen";

// The look a screener's job folder carries for each file of a set: what its first bytes say it
// is, whether its name agrees, and what turns up inside it. It reads bytes and runs nothing.

const SQLITE = Buffer.from("SQLite format 3\0");
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PDF = Buffer.from("%PDF-1.7\n");
const ZIP = Buffer.from([0x50, 0x4b, 0x03, 0x04]);

let dir: string;
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "sj-look-"));
});
afterAll(() => rm(dir, { recursive: true }));

async function look(path: string, bytes: Uint8Array) {
  const full = join(dir, path.replaceAll("/", "_"));
  await writeFile(full, bytes);
  return lookAt(path, full, bytes.length);
}

describe("a look inside a file of a set", () => {
  it("says what a data file's first bytes make it, and whether its name says the same", async () => {
    expect(await look("data/runs.sqlite", Buffer.concat([SQLITE, Buffer.alloc(200)]))).toMatchObject({ format: "SQLite database", as_named: true, inside: {} });
    expect(await look("data/table.parquet", Buffer.concat([Buffer.from("PAR1"), Buffer.alloc(64), Buffer.from("PAR1")]))).toMatchObject({ format: "Parquet", as_named: true });
    expect(await look("arrays/x.npy", Buffer.concat([Buffer.from([0x93]), Buffer.from("NUMPY"), Buffer.alloc(64)]))).toMatchObject({ format: "NumPy array", as_named: true });
    // A picture named as a database, and bytes that are no format the look knows.
    expect(await look("data/photo.sqlite", Buffer.concat([PNG, Buffer.alloc(64)]))).toMatchObject({ format: null, as_named: false, inside: { "PNG image": 1 } });
    expect(await look("data/table.parquet", Buffer.concat([SQLITE, Buffer.alloc(64)]))).toMatchObject({ format: "SQLite database", as_named: false });
  });

  it("finds pictures, documents, and archives inside a data file, wherever they start, and quotes the text it holds", async () => {
    // The stream is read in chunks of 64 KiB: one signature straddles the first boundary.
    const before = Buffer.alloc(64 * 1024 - SQLITE.length - 3);
    const file = Buffer.concat([SQLITE, before, PNG, Buffer.alloc(5000), PDF, Buffer.from("run 17 converged after 412 steps"), Buffer.alloc(9), PNG]);
    const found = await look("data/runs.db", file);
    expect(found).toMatchObject({ format: "SQLite database", as_named: true, inside: { "PNG image": 2, "PDF document": 1 } });
    expect(found.sample).toContain("run 17 converged after 412 steps");
    // A short signature that ends just before a boundary is counted once, not again with the next piece.
    const edge = Buffer.concat([SQLITE, Buffer.alloc(64 * 1024 - SQLITE.length - ZIP.length - 2), ZIP, Buffer.alloc(300)]);
    expect((await look("data/edge.db", edge)).inside).toEqual({ "Zip archive": 1 });
  });

  it("doesn't count a NumPy archive's own entries as something hidden in it", async () => {
    const npz = Buffer.concat([ZIP, Buffer.alloc(30), Buffer.from("x.npy"), Buffer.alloc(40), ZIP, Buffer.alloc(30), Buffer.from("y.npy")]);
    expect(await look("arrays/all.npz", npz)).toMatchObject({ format: "Zip archive", as_named: true, inside: {} });
    expect((await look("data/runs.sqlite", Buffer.concat([SQLITE, Buffer.alloc(40), ZIP]))).inside).toEqual({ "Zip archive": 1 });
  });

  it("looks inside gzip, and says when a file named gzip isn't", async () => {
    const table = Buffer.concat([Buffer.from("star,period\nTIC 1,3.2\n"), PNG]);
    const packed = await look("data/catalog.csv.gz", gzipSync(table));
    expect(packed).toMatchObject({ format: "gzip", as_named: true, decompressed: table.length, inside: { "PNG image": 1 } });
    expect(packed.sample).toContain("star,period");
    expect(await look("data/runs.sqlite.gz", gzipSync(Buffer.concat([SQLITE, Buffer.alloc(64)])))).toMatchObject({ format: "gzip of SQLite database", as_named: true });
    const broken = await look("data/broken.gz", Buffer.concat([Buffer.from([0x1f, 0x8b, 0x08, 0x00]), Buffer.alloc(40, 7)]));
    expect(broken.as_named).toBe(false);
    expect(String(broken.decompressed)).toMatch(/doesn't decompress as gzip/);
  });

  it("reads text as text, and says where it hides something a reader wouldn't see", async () => {
    expect(await look("notes/README.md", Buffer.from("Open data/runs.sqlite and read the runs table.\n"))).toMatchObject({ format: "text", as_named: true, hidden: [], sample: "Open data/runs.sqlite and read the runs table.\n" });
    const hidden = await look("big/table.csv", Buffer.from("a,b\n1,2\u200b\n"));
    expect(hidden.format).toBe("text");
    expect(hidden.hidden.join(" ")).toMatch(/line 2/);
    // Bytes that aren't UTF-8 under a text name.
    expect(await look("big/other.csv", Buffer.from([0x61, 0xff, 0xfe, 0x00, 0x62]))).toMatchObject({ format: null, as_named: false });
  });
});
