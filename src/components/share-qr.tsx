"use client";

import { useState } from "react";
import { Share2 } from "lucide-react";
import { tunnelBasename } from "@/lib/tunnel-filename";

export function ShareQr({ id, name }: { id: string; name: string }) {
  const [pending, setPending] = useState(false);
  const [ready, setReady] = useState<File | null>(null);
  const [message, setMessage] = useState("");
  const url = `/api/peers/${id}/qr?download=1`;

  async function share() {
    setMessage("");
    if (!navigator.canShare || !navigator.share) {
      setMessage("Use Download PNG, then share the file from your device.");
      return;
    }
    setPending(true);
    try {
      let file = ready;
      if (!file) {
        const response = await fetch(url, { cache: "no-store", credentials: "same-origin" });
        if (!response.ok || !response.headers.get("content-type")?.startsWith("image/png"))
          throw new Error("QR download failed. Check your session and download permission.");
        file = new File([await response.blob()], tunnelBasename(name, id) + ".png", {type: "image/png"});
      }
      if (!navigator.canShare({files: [file]})) {
        setMessage("Use Download PNG, then share the file from your device.");
        return;
      }
      if (!ready && navigator.userActivation && !navigator.userActivation.isActive) {
        setReady(file);
        setMessage("QR code ready. Select Share QR again to choose a recipient.");
        return;
      }
      await navigator.share({files: [file], title: name});
    } catch (error) {
      if (!(error instanceof DOMException && error.name === "AbortError"))
        setMessage(error instanceof Error ? error.message : "Sharing failed. Use Download PNG.");
    } finally {
      if (ready) setReady(null);
      setPending(false);
    }
  }
  return <><button type="button" className="button" disabled={pending} onClick={share}><Share2/>{pending ? "Preparing…" : "Share QR"}</button>
    {message && <span role="status" className="hint">{message}</span>}</>;
}
