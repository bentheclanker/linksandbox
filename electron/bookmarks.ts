import * as fs from "node:fs";
import * as path from "node:path";
import type { Bookmark } from "../shared/types";
import { randomToken } from "./qemu";

export class BookmarkStore {
  constructor(private file: string) {}

  list(): Bookmark[] {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, "utf8"));
      return Array.isArray(raw) ? raw : [];
    } catch {
      return [];
    }
  }

  add(url: string, title: string): Bookmark[] {
    const items = this.list().filter((b) => b.url !== url);
    items.push({ id: randomToken(4), url, title: title || url });
    this.save(items);
    return items;
  }

  remove(id: string): Bookmark[] {
    const items = this.list().filter((b) => b.id !== id && b.url !== id);
    this.save(items);
    return items;
  }

  private save(items: Bookmark[]) {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(this.file, JSON.stringify(items, null, 2));
  }
}
