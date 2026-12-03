"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { searchByIp, type AssetRow } from "@/lib/api";

export function AssetScanBadge({ ip }: { ip: string }) {
  const router = useRouter();
  const [rows, setRows] = useState<AssetRow[] | null>(null);

  useEffect(() => {
    if (!ip) {
      setRows([]);
      return;
    }
    searchByIp(ip)
      .then(setRows)
      .catch(() => setRows([]));
  }, [ip]);

  if (rows === null)
    return <span style={{ color: "#52525b", fontSize: "11px" }}>…</span>;
  if (rows.length === 0)
    return <span style={{ color: "#3f3f46", fontSize: "11px" }}>—</span>;

  const unique = Array.from(new Map(rows.map((r) => [r.scan_id, r])).values());
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
      {unique.map((r) => (
        <button
          key={r.scan_id}
          onClick={(e) => {
            e.stopPropagation();
            router.push(`/asset-scanning/${r.scan_id}/${r.id}`);
          }}
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px",
            background: "rgba(129,140,248,0.1)",
            border: "1px solid rgba(129,140,248,0.25)",
            borderRadius: "6px",
            padding: "3px 8px",
            fontSize: "11px",
            color: "#818cf8",
            cursor: "pointer",
            fontWeight: 600,
            whiteSpace: "nowrap",
          }}
        >
          <span style={{ color: "#a78bfa", fontFamily: "monospace" }}>
            {r.ip}
          </span>
          <span style={{ color: "#3f3f46" }}>·</span>
          <span style={{ color: "#6366f1", fontSize: "10px" }}>
            {r.scan_id.slice(0, 8)}…
          </span>
        </button>
      ))}
    </div>
  );
}
