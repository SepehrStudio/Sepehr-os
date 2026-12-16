export class UpdateManager {
  constructor(opts = {}) {
    this.apiBase = opts.apiBase || "/api/ota";
    this.currentVersion = opts.currentVersion || "44.0.0";
    this.onProgress = opts.onProgress || (() => {});
  }

  async check() {
    const res = await fetch(`${this.apiBase}/latest`, { cache: "no-store" });
    if (!res.ok) throw new Error("OTA check failed");
    const data = await res.json();
    if (!data.update) return null;
    if (data.update.version === this.currentVersion) return null;
    return data.update;
  }

  async downloadAndInstall(update) {
    this.onProgress({ phase: "download", percent: 0 });

    const res = await fetch(update.download_url);
    if (!res.ok) throw new Error("Download failed");

    const blob = await res.blob();
    const hash = await this.sha256(await blob.arrayBuffer());

    if (hash !== update.sha256) {
      throw new Error("SHA-256 mismatch — file is corrupted");
    }

    this.onProgress({ phase: "install", percent: 100 });

    const cache = await caches.open("sepehr-os-releases");
    await cache.put(
      new Request("/index.html"),
      new Response(blob, { headers: { "content-type": "text/html" } })
    );

    localStorage.setItem("sepehr_version", update.version);
    localStorage.setItem("sepehr_ota_pending", "1");
    location.reload();
  }

  async sha256(buf) {
    const digest = await crypto.subtle.digest("SHA-256", buf);
    return [...new Uint8Array(digest)]
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");
  }
    }
