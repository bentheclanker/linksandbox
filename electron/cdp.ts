/** Chrome DevTools Protocol helper: screencast frames + input forwarding. */
import type { CdpInputEvent } from "../shared/types";

export type FrameHandler = (frame: { data: string; width: number; height: number; sessionId?: string }) => void;

export class CdpSession {
  private ws: WebSocket | null = null;
  private id = 0;
  private pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private onFrame: FrameHandler | null = null;
  alive = false;

  static rewriteDebuggerUrl(raw: string, hostPort: number): string {
    try {
      const u = new URL(raw);
      u.hostname = "127.0.0.1";
      u.port = String(hostPort);
      return u.toString();
    } catch {
      return raw.replace(/ws:\/\/[^/]+/, `ws://127.0.0.1:${hostPort}`);
    }
  }

  static async discover(cdpPort: number, timeoutMs = 8000): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    let last = "";
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`http://127.0.0.1:${cdpPort}/json/version`, { signal: AbortSignal.timeout(1500) });
        if (res.ok) {
          const data = (await res.json()) as { webSocketDebuggerUrl?: string };
          if (data.webSocketDebuggerUrl) return CdpSession.rewriteDebuggerUrl(data.webSocketDebuggerUrl, cdpPort);
        }
        // Fallback: first page target
        const pages = await fetch(`http://127.0.0.1:${cdpPort}/json/list`, { signal: AbortSignal.timeout(1500) });
        if (pages.ok) {
          const list = (await pages.json()) as Array<{ webSocketDebuggerUrl?: string; type?: string }>;
          const page = list.find((t) => t.webSocketDebuggerUrl && (t.type === "page" || t.type === "browser")) || list[0];
          if (page?.webSocketDebuggerUrl) return CdpSession.rewriteDebuggerUrl(page.webSocketDebuggerUrl, cdpPort);
        }
      } catch (e) {
        last = e instanceof Error ? e.message : String(e);
      }
      await new Promise((r) => setTimeout(r, 400));
    }
    throw new Error(`Could not reach the sandboxed browser (CDP): ${last || "timeout"}`);
  }

  async connect(url: string): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(url);
      this.ws = ws;
      const t = setTimeout(() => reject(new Error("CDP websocket timeout")), 8000);
      ws.addEventListener("open", () => {
        clearTimeout(t);
        this.alive = true;
        resolve();
      });
      ws.addEventListener("error", () => {
        clearTimeout(t);
        reject(new Error("CDP websocket error"));
      });
      ws.addEventListener("close", () => {
        this.alive = false;
      });
      ws.addEventListener("message", (ev) => this.onMessage(String(ev.data)));
    });
  }

  private onMessage(raw: string) {
    let msg: { id?: number; result?: unknown; error?: { message?: string }; method?: string; params?: Record<string, unknown> };
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (typeof msg.id === "number" && this.pending.has(msg.id)) {
      const p = this.pending.get(msg.id)!;
      this.pending.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message || "CDP error"));
      else p.resolve(msg.result);
      return;
    }
    if (msg.method === "Page.screencastFrame" && msg.params && this.onFrame) {
      const p = msg.params as { data: string; metadata?: { deviceWidth?: number; deviceHeight?: number }; sessionId?: string };
      this.onFrame({
        data: p.data,
        width: p.metadata?.deviceWidth || 0,
        height: p.metadata?.deviceHeight || 0,
        sessionId: p.sessionId,
      });
      if (p.sessionId) void this.send("Page.screencastFrameAck", { sessionId: p.sessionId });
    }
  }

  send(method: string, params?: Record<string, unknown>): Promise<unknown> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return Promise.reject(new Error("CDP not connected"));
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws!.send(JSON.stringify({ id, method, params: params || {} }));
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`CDP timeout: ${method}`));
        }
      }, 10000);
    });
  }

  async startScreencast(onFrame: FrameHandler): Promise<void> {
    this.onFrame = onFrame;
    await this.send("Page.enable");
    await this.send("Page.startScreencast", { format: "jpeg", quality: 65, maxWidth: 1280, maxHeight: 800, everyNthFrame: 1 });
  }

  async input(ev: CdpInputEvent, view: { width: number; height: number }): Promise<void> {
    const mods = ev.modifiers || 0;
    if (ev.kind.startsWith("mouse") || ev.kind === "mouseWheel") {
      const x = ev.x ?? 0;
      const y = ev.y ?? 0;
      const type =
        ev.kind === "mousePressed" ? "mousePressed" : ev.kind === "mouseReleased" ? "mouseReleased" : ev.kind === "mouseWheel" ? "mouseWheel" : "mouseMoved";
      await this.send("Input.dispatchMouseEvent", {
        type,
        x,
        y,
        button: ev.button || "left",
        clickCount: ev.clickCount || 1,
        modifiers: mods,
        deltaX: ev.deltaX || 0,
        deltaY: ev.deltaY || 0,
      });
      return;
    }
    const type = ev.kind === "keyUp" ? "keyUp" : ev.kind === "char" ? "char" : "keyDown";
    await this.send("Input.dispatchKeyEvent", {
      type,
      key: ev.key,
      code: ev.code,
      text: ev.text,
      unmodifiedText: ev.text,
      modifiers: mods,
      windowsVirtualKeyCode: 0,
    });
    void view;
  }

  close() {
    this.alive = false;
    try {
      this.ws?.close();
    } catch {
      /* ignore */
    }
  }
}
