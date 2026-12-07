"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api } from "@/lib/client-api";

type ProxyStatus = { id: string; name: string; lastSeen: string | null; problem: string | null };

export function ProxyHealthWarning({ initial }: { initial: ProxyStatus[] }) {
  const [unavailable, setUnavailable] = useState(initial);
  const [stale, setStale] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    let loading = false;
    async function refresh() {
      if (document.hidden || loading) return;
      loading = true;
      try {
        const result = await api<ProxyStatus[]>("/api/proxy-health", { signal: controller.signal, cache: "no-store" });
        if (!controller.signal.aborted) {
          setUnavailable(result);
          setStale(false);
        }
      } catch {
        if (!controller.signal.aborted) setStale(true);
      } finally {
        loading = false;
      }
    }
    const timer = window.setInterval(refresh, 30000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      controller.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, []);

  if (!stale && !unavailable.length) return null;
  return <section className="card" role="status" aria-label="Proxy health">
    <div className="card-header">
      <h2>{unavailable.length ? "VLESS / VMess proxy unavailable" : "Proxy status unavailable"}</h2>
      <Link className="button button-small" href="/vpn-access">Open VPN access</Link>
    </div>
    <div className="card-body">
      {stale && <p>Could not refresh the proxy status.</p>}
      {unavailable.map(proxy => <p key={proxy.id}><strong>{proxy.name}</strong> · {proxy.lastSeen
        ? <>Last check-in <time dateTime={proxy.lastSeen}>{new Date(proxy.lastSeen).toISOString().replace("T", " ").slice(0, 19)} UTC</time></>
        : "Awaiting the first check-in from the paired container"}{proxy.problem && <> · {proxy.problem}</>}</p>)}
    </div>
  </section>;
}
