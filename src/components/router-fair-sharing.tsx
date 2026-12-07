"use client";

import { useEffect, useState, type FormEvent } from "react";
import { api } from "@/lib/client-api";

type Sharing = {
  enabled: boolean;
  uploadBps: string | null;
  downloadBps: string | null;
  accountCount: number;
  lastAppliedAt: string | null;
  lastError: string | null;
  warnings: string[];
};

export function RouterFairSharing({ routerId }: { routerId: string }) {
  const endpoint = `/api/routers/${routerId}/fair-sharing`;
  const [settings, setSettings] = useState<Sharing | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [limit, setLimit] = useState(false);
  const [upload, setUpload] = useState("");
  const [download, setDownload] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setSettings(null);
    setError("");
    api<Sharing>(endpoint, { signal: controller.signal, cache: "no-store" }).then(data => {
      if (controller.signal.aborted) return;
      setSettings(data);
      setEnabled(data.enabled);
      setLimit(Boolean(data.uploadBps && data.downloadBps));
      setUpload(data.uploadBps ? String(Number(data.uploadBps) / 1e6) : "");
      setDownload(data.downloadBps ? String(Number(data.downloadBps) / 1e6) : "");
    }).catch((failure: Error) => {
      if (!controller.signal.aborted) setError(failure.message);
    });
    return () => controller.abort();
  }, [endpoint, revision]);

  async function save(event: FormEvent) {
    event.preventDefault();
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await api(endpoint, {
        method: "PUT",
        body: JSON.stringify({
          enabled,
          uploadBps: enabled && limit ? String(Math.round(Number(upload) * 1e6)) : null,
          downloadBps: enabled && limit ? String(Math.round(Number(download) * 1e6)) : null,
        }),
      });
      setNotice("Settings saved.");
      setRevision(value => value + 1);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Could not apply the queue settings.");
    } finally {
      setBusy(false);
    }
  }

  return <section className="card" style={{ marginTop: 16 }}>
    <div className="card-header"><h2>Unlimited account bandwidth</h2></div>
    <div className="card-body">
      {error && <p className="form-message form-message-error" role="alert">{error}</p>}
      {!settings && (error
        ? <button className="button" onClick={() => setRevision(value => value + 1)}>Retry</button>
        : <p role="status">Loading queue settings…</p>)}
      {settings && <form className="form" onSubmit={save}>
        <label><input type="checkbox" checked={enabled} onChange={event => setEnabled(event.target.checked)} /> Share bandwidth between unlimited accounts</label>
        {enabled && <>
          <p>Uses <code>pcq-upload-default</code> for upload and <code>pcq-download-default</code> for download. Accounts can use spare capacity when others are idle.</p>
          <label><input type="checkbox" checked={limit} onChange={event => setLimit(event.target.checked)} /> Set a combined bandwidth ceiling</label>
          {limit ? <div className="form-grid">
            <label className="form-group">Total upload (Mbps)<input className="field" type="number" min="0.001" step="0.001" required value={upload} onChange={e => setUpload(e.target.value)} /></label>
            <label className="form-group">Total download (Mbps)<input className="field" type="number" min="0.001" step="0.001" required value={download} onChange={e => setDownload(e.target.value)} /></label>
          </div> : <p className="cell-sub">Uncapped PCQ shares traffic that queues on this router. A provider-side bottleneck can affect the split.</p>}
        </>}
        {settings.lastAppliedAt && <p>Last applied {new Date(settings.lastAppliedAt).toLocaleString()} · {settings.accountCount} accounts</p>}
        {settings.lastError && <p className="form-message form-message-error" role="alert">{settings.lastError}</p>}
        {settings.warnings?.map(warning => <p role="status" key={warning}>{warning}</p>)}
        {notice && <p role="status">{notice}</p>}
        <div className="button-row"><button type="submit" className="button button-primary" disabled={busy}>{busy ? "Applying…" : "Apply queue settings"}</button></div>
      </form>}
    </div>
  </section>;
}
