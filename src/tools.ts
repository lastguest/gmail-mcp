import { registerSyncTools } from "./sync.js";
import type { McpServer, ToolCallback } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { RequestHandlerExtra } from "@modelcontextprotocol/sdk/shared/protocol.js";
import type { ServerNotification, ServerRequest } from "@modelcontextprotocol/sdk/types.js";
import type { gmail_v1 } from "googleapis";
import { z } from "zod";
import { normalizeEmail, unknownAccountError } from "./auth.js";
import { parseMessage } from "./mime.js";

type Gmail = gmail_v1.Gmail;

export interface Accounts {
  clients: Map<string, Gmail>;
  /** The account this session's bearer token is bound to; used when `account` is omitted. */
  default: string;
}

const json = (v: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(v ?? {}, null, 2) }] });

// Google's errors say what failed, not what to do about it. Prefix the fix.
const explain = (err: unknown, account: string): string => {
  const e = err as { code?: number | string; message?: string; response?: { status?: number } };
  const status = Number(e.response?.status ?? e.code);
  const msg = e.message ?? String(err);
  if (status === 401 || /invalid_grant/.test(msg))
    return `Gmail authorization for ${account} expired or was revoked. Run \`gmail-mcp auth\` and sign in as ${account}. (${msg})`;
  if (status === 403 && /scope|insufficient/i.test(msg))
    return `The stored token for ${account} lacks the scope for this call. Run \`gmail-mcp auth\` and sign in as ${account} to grant the read-only scope. (${msg})`;
  if (status === 403) return `Gmail refused the request (permission or quota). (${msg})`;
  if (status === 404) return `Gmail could not find that resource; check the id. (${msg})`;
  if (status === 429) return `Gmail API rate limit hit; retry after a short delay. (${msg})`;
  return msg;
};
type Call = <T>(fn: () => Promise<{ data: T }>) => Promise<ReturnType<typeof json>>;
const caller = (account: string): Call => async (fn) => {
  try {
    return json((await fn()).data);
  } catch (err) {
    throw new Error(explain(err, account));
  }
};

const ids = {
  userId: z.literal("me").default("me").describe("Mailbox; 'me' is the authenticated user"),
  account: z.string().optional().describe("Signed-in Gmail address to act as. Omit for this token's account."),
};
const fmt = z.enum(["minimal", "full", "raw", "metadata"]).default("full");
export const registerTools = (server: McpServer, accounts: Accounts): void => {
  const known = () => [...accounts.clients.keys()].sort();
  const resolve = (account?: string): { email: string; gmail: Gmail } => {
    const email = normalizeEmail(account?.trim() || accounts.default);
    const gmail = accounts.clients.get(email);
    if (!gmail) throw unknownAccountError(email, known());
    return { email, gmail };
  };

  // Handlers receive the account's Gmail client and a `call` bound to that account's error messages.
  type Handler<S extends z.ZodRawShape> = (
    args: Omit<z.infer<z.ZodObject<S>>, "account">,
    gmail: Gmail,
    call: Call
  ) => ReturnType<ToolCallback<S>>;
  const tool = <S extends z.ZodRawShape>(name: string, description: string, shape: S, handler: Handler<S>) =>
    server.registerTool(name, { description, inputSchema: shape }, ((
      args: z.infer<z.ZodObject<S>>,
      _extra: RequestHandlerExtra<ServerRequest, ServerNotification>
    ) => {
      const { account, ...rest } = args as { account?: string };
      const { email, gmail } = resolve(account);
      return handler(rest as Omit<z.infer<z.ZodObject<S>>, "account">, gmail, caller(email));
      // Handler<S>'s return type (ReturnType<ToolCallback<S>>, reached through the generic `call`)
      // doesn't structurally overlap CallToolResult closely enough for a single `as ToolCallback<S>`;
      // TS requires routing through `unknown` first.
    }) as unknown as ToolCallback<S>);

  // ---- accounts ----
  server.registerTool("gmail_list_accounts",
    { description: "Gmail accounts this bearer token can act as, and the one used when `account` is omitted", inputSchema: {} },
    () => json({ accounts: known(), default: accounts.default }));

  // ---- users ----
  tool("gmail_get_profile", "Mailbox profile: email, message/thread totals, historyId", ids,
    (a, gmail, call) => call(() => gmail.users.getProfile(a)));
  // ---- messages ----
  tool("gmail_list_messages", "List message ids matching a Gmail search query",
    { ...ids, q: z.string().optional().describe("Gmail search syntax, e.g. 'from:x is:unread'"),
      labelIds: z.array(z.string()).optional(), maxResults: z.number().int().min(1).max(500).optional().describe("Defaults to the Gmail API default of 100"),
      pageToken: z.string().optional(), includeSpamTrash: z.boolean().optional() },
    (a, gmail, call) => call(() => gmail.users.messages.list(a)));
  tool("gmail_get_message", "Get one message. format=full returns decoded, untruncated text and html bodies plus attachment metadata; raw returns the whole RFC 822 source",
    { ...ids, id: z.string(), format: fmt, metadataHeaders: z.array(z.string()).optional() },
    (a, gmail, call) => call(async () => {
      const { data } = await gmail.users.messages.get(a);
      return { data: a.format === "full" ? parseMessage(data) : data };
    }));
  tool("gmail_list_threads", "List threads matching a query",
    { ...ids, q: z.string().optional(), labelIds: z.array(z.string()).optional(),
      maxResults: z.number().int().min(1).max(500).optional().describe("Defaults to the Gmail API default of 100"), pageToken: z.string().optional(), includeSpamTrash: z.boolean().optional() },
    (a, gmail, call) => call(() => gmail.users.threads.list(a)));
  tool("gmail_get_thread", "Get a thread with every message fully decoded (untruncated bodies, attachment metadata)",
    { ...ids, id: z.string(), format: fmt, metadataHeaders: z.array(z.string()).optional() },
    (a, gmail, call) => call(async () => {
      const { data } = await gmail.users.threads.get(a);
      return { data: a.format === "full"
        ? { id: data.id, historyId: data.historyId, snippet: data.snippet, messages: (data.messages ?? []).map(parseMessage) }
        : data };
    }));
  tool("gmail_list_labels", "List labels", ids, (a, gmail, call) => call(() => gmail.users.labels.list(a)));
  tool("gmail_get_label", "Get a label with message/thread counts", { ...ids, id: z.string() }, (a, gmail, call) => call(() => gmail.users.labels.get(a)));
  // ---- history ----
  tool("gmail_list_history", "Mailbox changes since a historyId",
    { ...ids, startHistoryId: z.string(), historyTypes: z.array(z.enum(["messageAdded", "messageDeleted", "labelAdded", "labelRemoved"])).optional(),
      labelId: z.string().optional(), maxResults: z.number().int().min(1).max(500).optional(), pageToken: z.string().optional() },
    (a, gmail, call) => call(() => gmail.users.history.list(a)));


  registerSyncTools(server, accounts.clients.get(accounts.default)!, accounts.default);
};
