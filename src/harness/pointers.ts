import { constants } from "node:fs";
import { chmod, copyFile, mkdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { EXTERNAL_DATA, externalBytes, readExternalData, type ExternalData, type ExternalFile } from "../external";
import { parseJson } from "../json";
import { HarnessError, type Deps } from "./context";
import { exists, saveChecked, sha256File, under } from "./files";
import { plural, size } from "./format";

/** How many redirects a pointer's URL may take to its file, each to another https URL. */
const MAX_REDIRECTS = 10;
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
/** How long a fetch may go without a byte arriving before the harness gives up on it. */
const IDLE_MINUTES = 5;

/** What a pointer says of a public file: where it goes, the URL of its bytes, and their SHA-256 and size. */
export type Pointer = Pick<ExternalFile, "path" | "url" | "sha256" | "bytes">;

/** A public file a run fetched, as run.json and the report record it. */
export interface PointedFile {
  path: string;
  url: string;
  sha256: string;
  bytes: number;
  /** Whether this run fetched it, rather than finding it kept from an earlier run. */
  fetched: boolean;
  /** Where its bytes came from in the end, when its URL redirected. */
  from?: string;
  /** Why its URL failed, when its bytes came from the node's copy instead. */
  copy_because?: string;
}

/** A link to the node's copy of a file a bundle points at, as a job carries it (`pointed_copies`). */
export interface CopyLink {
  url: string;
  method: string;
  headers: Record<string, string>;
  expires_at: string;
  digest: string;
  bytes: number;
}

/**
 * The node's copies of the files a job's bundle points at, by path, and the node they came
 * from, against which a link the node's own transfer route made is read.
 */
export interface Copies {
  node: string;
  links: Record<string, CopyLink>;
}

/**
 * The public files a bundle points at, from its data/external.json, read against the paths of
 * its own files: none when it has no data/external.json. Throws when the file can't be used,
 * as a node refuses a bundle whose pointers break the schema or the path rules.
 */
export async function readPointers(bundleDir: string, paths: Iterable<string>): Promise<ExternalData> {
  const all = new Set(paths);
  if (!all.has(EXTERNAL_DATA)) return [];
  let value: unknown;
  try {
    value = parseJson(await readFile(under(bundleDir, EXTERNAL_DATA), "utf8"));
  } catch (error) {
    throw new HarnessError(`${EXTERNAL_DATA} isn't valid JSON: ${(error as Error).message}`);
  }
  const read = readExternalData(value, all);
  if (read.issues) {
    throw new HarnessError(
      `${EXTERNAL_DATA} can't be used: ${read.issues.map((issue) => `${issue.path || "/"} ${issue.message}`).join("; ")}`,
    );
  }
  return read.files;
}

/** One line saying what a bundle points at, or nothing when it points at nothing. */
export function describePointers(files: ExternalData): string | null {
  if (files.length === 0) return null;
  const hosts = [...new Set(files.map((file) => new URL(file.url).host))];
  return `${plural(files.length, "public file")} (${size(externalBytes(files))}) from ${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? ` and ${plural(hosts.length - 3, "other host")}` : ""}`;
}

/**
 * Makes sure each file a bundle points at is in `store`, named by its digest: one an earlier
 * run kept is used again once its SHA-256 checks; any other is fetched from its URL, following
 * only redirects to other https URLs, stopping at more bytes than it names, and kept only if
 * its size and SHA-256 match. Each host a URL names learns that someone fetched it, and from
 * where. Throws, naming the file, when one can't be had.
 */
export async function fetchPointed(
  files: readonly Pointer[],
  store: string,
  deps: Deps,
  copies?: Copies,
  /** What names the files, for what the harness says when one can't be had: a bundle's data/external.json unless another says so. */
  names: string = EXTERNAL_DATA,
): Promise<PointedFile[]> {
  await mkdir(store, { recursive: true });
  const fetched: PointedFile[] = [];
  for (const file of files) {
    const kept = keptAt(store, file);
    const record = { path: file.path, url: file.url, sha256: file.sha256, bytes: file.bytes };
    if ((await exists(kept)) && `sha256:${await sha256File(kept)}` === file.sha256) {
      fetched.push({ ...record, fetched: false });
      continue;
    }
    deps.print(`Fetching ${file.path} (${size(file.bytes)}) from ${file.url}...`);
    try {
      const from = await fetchFile(file, kept, deps, names);
      fetched.push({ ...record, fetched: true, ...(from && { from }) });
    } catch (error) {
      // A host that went dark after the work was submitted says nothing about the work, so the
      // node's copy, checked against the same size and SHA-256, stands in for it.
      const link = copies?.links[file.path];
      if (!(error instanceof HarnessError) || !link || link.digest !== file.sha256 || link.bytes !== file.bytes) throw error;
      const because = error.message;
      deps.print(`${because}. Fetching the node's copy instead...`);
      await fetchCopy(file, link, copies!.node, kept, because, deps, names);
      fetched.push({ ...record, fetched: true, copy_because: because });
    }
  }
  return fetched;
}

/** Fetches the node's copy of a file into `destination`, checked against the size and SHA-256 its pointer names. */
async function fetchCopy(file: Pointer, link: CopyLink, node: string, destination: string, because: string, deps: Deps, names: string) {
  const failed = (why: string) => new HarnessError(`${because}, and the node's copy couldn't be fetched either: ${why}`);
  if (Date.parse(link.expires_at) <= deps.now().getTime()) {
    throw failed(
      names === EXTERNAL_DATA ? "its link has run out; ask for your job again with the job command, which brings fresh links, then run again" : "its link has run out; run the command again for a fresh one",
    );
  }
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const wait = () => {
    clearTimeout(timer);
    timer = setTimeout(() => controller.abort(), IDLE_MINUTES * 60_000);
  };
  try {
    wait();
    // A link the node's own transfer route made is read against the node; storage's are whole URLs.
    const response = await deps.fetch(new URL(link.url, node), { headers: link.headers, signal: controller.signal });
    if (!response.ok || !response.body) throw failed(`the node answered ${response.status}`);
    try {
      await saveChecked(response.body, destination, { digest: file.sha256, bytes: file.bytes }, names, wait);
    } catch (error) {
      if (error instanceof HarnessError) throw failed(error.message);
      throw error;
    }
  } catch (error) {
    if (error instanceof HarnessError) throw error;
    if (controller.signal.aborted) throw failed(`nothing arrived for ${IDLE_MINUTES} minutes`);
    throw failed((error as Error).message);
  } finally {
    clearTimeout(timer);
  }
}

/** Puts each file a bundle points at where its path says in a run's workspace, as a copy the run may change. */
export async function placePointed(files: ExternalData, store: string, workspace: string): Promise<void> {
  for (const file of files) {
    const target = under(workspace, file.path);
    await mkdir(dirname(target), { recursive: true });
    await copyFile(keptAt(store, file), target, constants.COPYFILE_FICLONE);
    await chmod(target, 0o644);
  }
}

function keptAt(store: string, file: Pointer): string {
  return join(store, file.sha256.slice("sha256:".length));
}

/** Fetches one file into `destination`, checked; returns where its bytes came from when its URL redirected. */
async function fetchFile(file: Pointer, destination: string, deps: Deps, names: string): Promise<string | undefined> {
  const failed = (why: string) => new HarnessError(`Couldn't fetch ${file.path}, which ${names} points at: ${why}`);
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const wait = () => {
    clearTimeout(timer);
    timer = setTimeout(() => controller.abort(), IDLE_MINUTES * 60_000);
  };
  let url = new URL(file.url);
  try {
    for (let redirects = 0; ; redirects++) {
      wait();
      const response = await deps.fetch(url, { redirect: "manual", signal: controller.signal });
      if (REDIRECTS.has(response.status)) {
        await response.body?.cancel().catch(() => {});
        const location = response.headers.get("location");
        if (!location) throw failed(`${url.href} answered ${response.status} without saying where to go`);
        const next = new URL(location, url);
        if (next.protocol !== "https:") throw failed(`${url.href} sends it to ${next.href}, which isn't https`);
        if (redirects >= MAX_REDIRECTS) throw failed(`${file.url} redirects more than ${MAX_REDIRECTS} times`);
        url = next;
        continue;
      }
      if (!response.ok || !response.body) throw failed(`${url.href} answered ${response.status}`);
      try {
        await saveChecked(response.body, destination, { digest: file.sha256, bytes: file.bytes }, names, wait);
      } catch (error) {
        if (error instanceof HarnessError) throw failed(error.message);
        throw error;
      }
      return redirects > 0 ? url.href : undefined;
    }
  } catch (error) {
    if (error instanceof HarnessError) throw error;
    if (controller.signal.aborted) throw failed(`nothing arrived from ${url.href} for ${IDLE_MINUTES} minutes`);
    throw failed((error as Error).message);
  } finally {
    clearTimeout(timer);
  }
}
