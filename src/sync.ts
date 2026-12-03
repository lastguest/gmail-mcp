import { promises as fs } from "node:fs";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { gmail_v1 } from "googleapis";
import { z } from "zod";

type Cursor = { mode: "snapshot" | "history"; start: string; page?: string };
type Event = { key: string; type: string; messageId: string; threadId?: string; labels?: string[] };
type Batch = { id: string; mode: Cursor["mode"]; events: Event[]; next: Cursor; recovery: boolean };
type State = { version: 1; cursor: Cursor; pending?: Batch; lastAck?: string; recovery: boolean };

const validId = (id: unknown): id is string => typeof id === "string" && /^\d+$/.test(id);
const hash = (v: unknown) => createHash("sha256").update(JSON.stringify(v)).digest("hex");
const status = (err: unknown) => {
  const e = err as { code?: string | number; response?: { status?: number } };
  return Number(e.response?.status ?? e.code);
};
const locks = new Map<string, Promise<unknown>>();
async function serialized<T>(file: string, fn: () => Promise<T>): Promise<T> {
  const prev = locks.get(file) ?? Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  locks.set(file, next);
  try { return await next; } finally { if (locks.get(file) === next) locks.delete(file); }
}

export function historyEvents(records: gmail_v1.Schema$History[]): Event[] {
  const events = new Map<string, Event>();
  for (const record of records) {
    const add = (type: string, m?: gmail_v1.Schema$Message | null, labels?: string[] | null) => {
      if (!m?.id || !validId(record.id)) throw new Error("Incomplete Gmail history record");
      const sorted = labels ? [...new Set(labels)].sort() : undefined;
      const key = hash([record.id, type, m.id, sorted]);
      events.set(key, { key, type, messageId: m.id, threadId: m.threadId ?? undefined, labels: sorted });
    };
    for (const x of record.messagesAdded ?? []) add("messageAdded", x.message);
    for (const x of record.messagesDeleted ?? []) add("messageDeleted", x.message);
    for (const x of record.labelsAdded ?? []) add("labelAdded", x.message, x.labelIds);
    for (const x of record.labelsRemoved ?? []) add("labelRemoved", x.message, x.labelIds);
  }
  return [...events.values()];
}

export class SyncStore {
  readonly file: string;
  constructor(private readonly gmail: gmail_v1.Gmail, dir: string, email: string) {
    this.file = path.resolve(dir, hash(email) + ".json");
  }
  private async read(): Promise<State | undefined> {
    try {
      const s = JSON.parse(await fs.readFile(this.file, "utf8")) as State;
      if (s.version !== 1 || !validId(s.cursor?.start) || !["snapshot", "history"].includes(s.cursor.mode))
        throw new Error("Invalid sync state; restore from backup");
      return s;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw e;
    }
  }
  private async write(s: State): Promise<void> {
    const dir = path.dirname(this.file);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const temp = this.file + "." + randomUUID() + ".tmp";
    try {
      const f = await fs.open(temp, "wx", 0o600);
      try { await f.writeFile(JSON.stringify(s)); await f.sync(); } finally { await f.close(); }
      await fs.rename(temp, this.file);
      const d = await fs.open(dir, "r");
      try { await d.sync(); } finally { await d.close(); }
    } finally { await fs.rm(temp, { force: true }); }
  }
  private async baseline(recovery: boolean): Promise<State> {
    const { data } = await this.gmail.users.getProfile({ userId: "me" });
    if (!validId(data.historyId)) throw new Error("Gmail profile has no historyId");
    const s: State = { version: 1, cursor: { mode: "snapshot", start: data.historyId }, recovery };
    await this.write(s);
    return s;
  }
  poll(): Promise<Batch> {
    return serialized(this.file, async () => {
      let s = await this.read() ?? await this.baseline(false);
      if (s.pending) return s.pending;
      let events: Event[];
      let next: Cursor;
      for (;;) {
        const c = s.cursor;
        if (c.mode === "snapshot") {
          const { data } = await this.gmail.users.messages.list({ userId: "me", maxResults: 100, pageToken: c.page, includeSpamTrash: false });
          events = (data.messages ?? []).map(m => {
            if (!m.id) throw new Error("Snapshot message missing id");
            return { key: hash(["snapshot", c.start, m.id]), type: "snapshot", messageId: m.id, threadId: m.threadId ?? undefined };
          });
          next = data.nextPageToken ? { ...c, page: data.nextPageToken } : { mode: "history", start: c.start };
          break;
        }
        try {
          const { data } = await this.gmail.users.history.list({ userId: "me", startHistoryId: c.start, pageToken: c.page, maxResults: 100 });
          events = historyEvents(data.history ?? []);
          if (!data.nextPageToken && !validId(data.historyId)) throw new Error("Missing final historyId");
          next = data.nextPageToken ? { ...c, page: data.nextPageToken } : { mode: "history", start: data.historyId! };
          break;
        } catch (e) {
          if (status(e) !== 404) throw e;
          // Expired history cannot be reconstructed. Enumerate the current mailbox,
          // then catch changes since a baseline captured BEFORE enumeration.
          s = await this.baseline(true);
        }
      }
      const batch: Batch = { id: randomUUID(), mode: s.cursor.mode, events, next, recovery: s.recovery };
      await this.write({ ...s, pending: batch });
      return batch;
    });
  }
  ack(id: string): Promise<{ acknowledged: boolean }> {
    return serialized(this.file, async () => {
      const s = await this.read();
      if (s?.lastAck === id) return { acknowledged: true };
      if (!s?.pending || s.pending.id !== id) throw new Error("Unknown or stale batch id");
      const { next } = s.pending;
      await this.write({ version: 1, cursor: next, lastAck: id, recovery: s.recovery && next.mode === "snapshot" });
      return { acknowledged: true };
    });
  }
}

export function registerSyncTools(server: McpServer, gmail: gmail_v1.Gmail, email: string): void {
  const dir = process.env.GMAIL_MCP_SYNC_DIR;
  if (!dir) throw new Error("GMAIL_MCP_SYNC_DIR must point to a persistent directory");
  const sync = new SyncStore(gmail, dir, email);
  const json = (v: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(v) }] });
  server.registerTool("gmail_sync_poll", {
    description: "Read next durable mailbox change page. Pending pages replay until acknowledged. Initial/expired cursor yields snapshot pages; inspect current messages before acting. Event keys support client deduplication. No Gmail mutations.",
    inputSchema: {},
  }, async () => json(await sync.poll()));
  server.registerTool("gmail_sync_ack", {
    description: "Acknowledge this batch only after its events have been durably processed. Advances local sync cursor, not Gmail state.",
    inputSchema: { batchId: z.string().uuid() },
  }, async ({ batchId }) => json(await sync.ack(batchId)));
}
