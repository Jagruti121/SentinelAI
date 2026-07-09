import React, { useState } from "react";
import { useParams, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { fetchScan, analyzeScan, fixScan, downloadUrl } from "../api";
import "../index.css";

// ─── helpers ───────────────────────────────────────────────

const SEV_COLORS = {
  critical: { text: "#FF3B30", bg: "#3B0A0A", bdr: "#801D18" },
  high:     { text: "#FFCC00", bg: "#332900", bdr: "#806600" },
  medium:   { text: "#007AFF", bg: "#001A33", bdr: "#003D80" },
  low:      { text: "#888",    bg: "#111",    bdr: "#222" },
};
function sevColor(s) { return SEV_COLORS[(s||"low").toLowerCase()] || SEV_COLORS.low; }

function Chip({ sev }) {
  const c = sevColor(sev);
  return (
    <span style={{
      fontFamily: "var(--font-mono)", fontSize: 9, fontWeight: 700,
      letterSpacing: "0.14em", textTransform: "uppercase",
      padding: "2px 7px", border: `1px solid ${c.bdr}`,
      background: c.bg, color: c.text,
    }}>{(sev||"low").toUpperCase()}</span>
  );
}

function StatusBadge({ status }) {
  const map = {
    uploaded:  ["UPLOADED",  "#007AFF"],
    analyzing: ["ANALYZING", "#FFCC00"],
    completed: ["ANALYZED",  "#00CC44"],
    fixing:    ["FIXING",    "#FFCC00"],
    fixed:     ["FIXED",     "#00CC44"],
    error:     ["ERROR",     "#FF3B30"],
  };
  const [label, color] = map[status] || [status.toUpperCase(), "#888"];
  const spin = status === "analyzing" || status === "fixing";
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: 6,
      fontFamily: "var(--font-mono)", fontSize: 10, fontWeight: 700,
      letterSpacing: "0.16em", color,
      padding: "3px 10px", border: `1px solid ${color}22`,
      background: `${color}11`,
    }}>
      {spin ? <span className="spinner" style={{ width: 8, height: 8 }} /> :
               <span style={{ width: 6, height: 6, borderRadius: "50%", background: color, boxShadow: `0 0 5px ${color}` }} />}
      {label}
    </span>
  );
}

function DiffViewer({ diff }) {
  if (!diff) return <p style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "#333" }}>No changes.</p>;
  return (
    <div style={{ fontFamily: "var(--font-mono)", fontSize: 12, lineHeight: 1.7 }}>
      {diff.split("\n").map((line, i) => {
        if (line.startsWith("+") && !line.startsWith("+++"))
          return <div key={i} style={{ background: "rgba(0,51,17,0.5)", borderLeft: "2px solid #00CC44", paddingLeft: 4, whiteSpace: "pre" }}>{line}</div>;
        if (line.startsWith("-") && !line.startsWith("---"))
          return <div key={i} style={{ background: "rgba(51,10,10,0.5)", borderLeft: "2px solid #FF3B30", paddingLeft: 4, whiteSpace: "pre" }}>{line}</div>;
        if (line.startsWith("@@"))
          return <div key={i} style={{ color: "#007AFF", padding: "0 4px", whiteSpace: "pre" }}>{line}</div>;
        return <div key={i} style={{ color: "#333", whiteSpace: "pre" }}>{line || " "}</div>;
      })}
    </div>
  );
}

function VulnCard({ v, fix }) {
  const [open, setOpen] = useState(false);
  const c = sevColor(v.severity);
  return (
    <div style={{
      border: "1px solid #1A1A1A",
      borderLeft: `3px solid ${c.text}`,
      marginBottom: 1, background: open ? "#0D0D0D" : "#090909",
    }}>
      <div
        data-testid={`vuln-${v.id}`}
        onClick={() => setOpen(o => !o)}
        style={{ display: "flex", alignItems: "center", gap: 12, padding: "12px 16px", cursor: "pointer" }}
      >
        <span style={{ color: "#333", fontSize: 10 }}>{open ? "▼" : "▶"}</span>
        <Chip sev={v.severity} />
        <span style={{ flex: 1, fontWeight: 600, fontSize: 14, color: "#F0F0F0" }}>{v.title}</span>
        {v.owasp && <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "#333", letterSpacing: "0.08em" }}>{v.owasp}</span>}
        {v.cwe   && <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "#333" }}>{v.cwe}</span>}
        {v.file  && (
          <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "#444" }}>
            {v.file}{v.line ? `:${v.line}` : ""}
          </span>
        )}
      </div>

      {open && (
        <div style={{ padding: "0 16px 20px 44px", borderTop: "1px solid #141414" }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20, marginTop: 16 }}>
            <div>
              <p className="label-tag" style={{ marginBottom: 6 }}>Description</p>
              <p style={{ color: "#777", fontSize: 13, lineHeight: 1.6 }}>{v.description}</p>
            </div>
            <div>
              <p className="label-tag" style={{ marginBottom: 6 }}>Impact</p>
              <p style={{ color: "#777", fontSize: 13, lineHeight: 1.6 }}>{v.impact || "—"}</p>
            </div>
          </div>
          {v.snippet && (
            <div style={{ marginTop: 16 }}>
              <p className="label-tag" style={{ marginBottom: 6 }}>Vulnerable Code</p>
              <pre style={{
                background: "#050505", border: "1px solid #1A1A1A",
                padding: "10px 14px", fontSize: 12, fontFamily: "var(--font-mono)",
                color: "#F0F0F0", overflowX: "auto", whiteSpace: "pre-wrap",
              }}>{v.snippet}</pre>
            </div>
          )}
          <div style={{ marginTop: 16 }}>
            <p className="label-tag" style={{ marginBottom: 6 }}>Fix Recommendation</p>
            <div style={{
              background: "#001409", border: "1px solid #002810",
              padding: "10px 14px", fontSize: 13, color: "#777", lineHeight: 1.6, whiteSpace: "pre-wrap",
            }}>{v.fix_recommendation}</div>
          </div>
          {fix && (
            <div style={{ marginTop: 16 }}>
              <p className="label-tag" style={{ marginBottom: 6 }}>Applied Patch — {fix.path}</p>
              <div style={{ background: "#050505", border: "1px solid #1A1A1A", padding: "10px 14px", maxHeight: 280, overflowY: "auto" }}>
                <DiffViewer diff={fix.diff} />
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function TestCard({ tc }) {
  const catCol = { unit: "#007AFF", integration: "#FFCC00", security: "#FF3B30", ui: "#888" };
  const kindCol = tc.kind === "positive" ? "#00CC44" : "#FF3B30";
  return (
    <div style={{
      border: "1px solid #1A1A1A",
      borderLeft: `3px solid ${catCol[tc.category] || "#333"}`,
      padding: "14px 16px", marginBottom: 1, background: "#090909",
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
        <span style={{
          fontFamily: "var(--font-mono)", fontSize: 9, fontWeight: 700, letterSpacing: "0.14em",
          textTransform: "uppercase", color: kindCol, border: `1px solid ${kindCol}33`,
          background: `${kindCol}11`, padding: "1px 6px",
        }}>{tc.kind}</span>
        <span style={{
          fontFamily: "var(--font-mono)", fontSize: 9, fontWeight: 700, letterSpacing: "0.14em",
          textTransform: "uppercase", color: catCol[tc.category] || "#888",
        }}>{tc.category}</span>
        <span style={{ flex: 1, fontWeight: 600, fontSize: 13, color: "#F0F0F0" }}>{tc.title}</span>
      </div>
      {tc.steps?.length > 0 && (
        <ol style={{ paddingLeft: 18, color: "#666", fontSize: 12, lineHeight: 1.7, margin: "6px 0" }}>
          {tc.steps.map((s, i) => <li key={i}>{s}</li>)}
        </ol>
      )}
      {tc.expected && (
        <p style={{
          fontFamily: "var(--font-mono)", fontSize: 11, color: "#333",
          borderTop: "1px solid #141414", paddingTop: 8, marginTop: 8,
        }}>✓ {tc.expected}</p>
      )}
    </div>
  );
}

// ─── Main ──────────────────────────────────────────────────

export default function ScanPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [tab, setTab]         = useState("vulns");
  const [actLoad, setActLoad] = useState(null);
  const [actErr, setActErr]   = useState("");

  const { data: scan, isLoading } = useQuery({
    queryKey: ["scan", id],
    queryFn: () => fetchScan(id),
    refetchInterval: d => (d?.status === "analyzing" || d?.status === "fixing") ? 2500 : false,
  });

  const run = async (fn, label) => {
    setActLoad(label); setActErr("");
    try { await fn(); qc.invalidateQueries(["scan", id]); qc.invalidateQueries(["scans"]); }
    catch (e) { setActErr(e?.response?.data?.detail || e.message || `${label} failed`); }
    setActLoad(null);
  };

  if (isLoading || !scan) return (
    <div style={{ display: "flex", alignItems: "center", justifyContent: "center", height: "60vh", gap: 12 }}>
      <span className="spinner" />
      <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "#555" }}>Loading scan…</span>
    </div>
  );

  const vulns  = scan.vulnerabilities || [];
  const tests  = scan.test_cases || [];
  const fixes  = scan.fixes || [];
  const fixMap = Object.fromEntries(fixes.map(f => [f.path, f]));
  const sevC   = { critical: 0, high: 0, medium: 0, low: 0 };
  vulns.forEach(v => { const s = (v.severity||"low").toLowerCase(); if (s in sevC) sevC[s]++; });

  const isRunning  = scan.status === "analyzing" || scan.status === "fixing";
  const canAnalyze = scan.status === "uploaded" || scan.status === "error";
  const canFix     = scan.status === "completed" && vulns.length > 0;
  const canDownload= scan.status === "fixed";

  const TABS = [
    { key: "vulns",  label: `Vulnerabilities (${vulns.length})` },
    { key: "tests",  label: `Test Cases (${tests.length})` },
    { key: "fixes",  label: `Patches (${fixes.length})` },
    { key: "arch",   label: "Architecture" },
  ];

  return (
    <div style={{ maxWidth: 1100, margin: "0 auto", padding: "40px 40px 100px" }}>

      {/* back */}
      <button
        className="btn"
        data-testid="back-btn"
        onClick={() => navigate("/")}
        style={{ marginBottom: 28, fontSize: 10, padding: "7px 12px" }}
      >← Dashboard</button>

      {/* header */}
      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 16, flexWrap: "wrap", marginBottom: 32 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
            <span className="label-tag">{scan.source_type === "github" ? "⌥ GitHub" : "⊞ ZIP"}</span>
            <StatusBadge status={scan.status} />
          </div>
          <h1 style={{
            fontFamily: "var(--font-body)", fontSize: 30, fontWeight: 900,
            letterSpacing: "-0.02em", color: "#F0F0F0", textTransform: "uppercase",
          }}>{scan.name}</h1>
          {scan.source_ref && (
            <p style={{ fontFamily: "var(--font-mono)", fontSize: 11, color: "#333", marginTop: 4 }}>{scan.source_ref}</p>
          )}
        </div>

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {canAnalyze && (
            <button className="btn" data-testid="analyze-btn" disabled={!!actLoad}
              onClick={() => run(() => analyzeScan(id), "analyze")}
              style={{ borderColor: "#007AFF", color: "#007AFF" }}>
              {actLoad === "analyze" ? <><span className="spinner" />Analyzing…</> : "▶ Analyze"}
            </button>
          )}
          {canFix && (
            <button className="btn" data-testid="fix-btn" disabled={!!actLoad}
              onClick={() => { run(() => fixScan(id), "fix"); setTab("fixes"); }}
              style={{ background: "#FF3B30", borderColor: "#FF3B30", color: "#fff" }}>
              {actLoad === "fix" ? <><span className="spinner" />Fixing…</> : "⚙ Fix Vulnerabilities"}
            </button>
          )}
          {canDownload && (
            <a href={downloadUrl(id)} className="btn" data-testid="download-btn" style={{ textDecoration: "none" }}>
              ↓ Download Patched
            </a>
          )}
        </div>
      </div>

      {/* error */}
      {(actErr || scan.error) && (
        <div style={{
          background: "#3B0A0A", border: "1px solid #801D18",
          padding: "9px 14px", marginBottom: 20,
        }}>
          <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "#FF3B30" }}>
            ✕ {actErr || scan.error}
          </span>
        </div>
      )}

      {/* stat strip */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(6,1fr)", gap: 1, marginBottom: 28, border: "1px solid #1A1A1A" }}>
        {[
          { label: "Files",    val: scan.file_count || "—",           color: "#F0F0F0" },
          { label: "Lines",    val: scan.total_lines?.toLocaleString() || "—", color: "#F0F0F0" },
          { label: "Critical", val: sevC.critical, color: "#FF3B30" },
          { label: "High",     val: sevC.high,     color: "#FFCC00" },
          { label: "Medium",   val: sevC.medium,   color: "#007AFF" },
          { label: "Low",      val: sevC.low,      color: "#888" },
        ].map((s, i) => (
          <div key={i} style={{ padding: "16px 18px", background: "#090909", borderRight: i < 5 ? "1px solid #1A1A1A" : "none" }}>
            <p className="label-tag" style={{ fontSize: 9, marginBottom: 4 }}>{s.label}</p>
            <p style={{ fontFamily: "var(--font-mono)", fontSize: 22, fontWeight: 700, color: s.color }}>{s.val}</p>
          </div>
        ))}
      </div>

      {/* languages */}
      {(scan.languages || []).length > 0 && (
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 28 }}>
          {scan.languages.map(l => (
            <span key={l} style={{
              fontFamily: "var(--font-mono)", fontSize: 10, fontWeight: 600,
              padding: "3px 10px", border: "1px solid #1E1E1E", color: "#555",
            }}>{l}</span>
          ))}
        </div>
      )}

      {/* tabs */}
      <div style={{ borderBottom: "1px solid #1A1A1A", marginBottom: 24, display: "flex" }}>
        {TABS.map(t => (
          <button key={t.key} data-testid={`tab-${t.key}`} onClick={() => setTab(t.key)}
            style={{
              padding: "10px 16px", background: "transparent", border: "none",
              borderBottom: tab === t.key ? "2px solid #FF3B30" : "2px solid transparent",
              color: tab === t.key ? "#F0F0F0" : "#333",
              fontFamily: "var(--font-mono)", fontSize: 10, fontWeight: 700,
              letterSpacing: "0.12em", textTransform: "uppercase", cursor: "pointer",
            }}>{t.label}</button>
        ))}
      </div>

      {/* ── VULNERABILITIES ── */}
      {tab === "vulns" && (
        <div>
          {isRunning && scan.status === "analyzing" && <PipelineConsole status={scan.status} name={scan.name} />}
          {vulns.length === 0 && !isRunning ? (
            <div style={{ padding: 48, textAlign: "center", border: "1px solid #1A1A1A", background: "#080808" }}>
              <p style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "#333" }}>
                · No vulnerabilities yet — run an analysis ·
              </p>
            </div>
          ) : (
            ["critical","high","medium","low"].map(sev => {
              const g = vulns.filter(v => (v.severity||"low").toLowerCase() === sev);
              if (!g.length) return null;
              return (
                <div key={sev} style={{ marginBottom: 24 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
                    <Chip sev={sev} />
                    <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "#333" }}>
                      {g.length} finding{g.length !== 1 ? "s" : ""}
                    </span>
                  </div>
                  {g.map(v => <VulnCard key={v.id} v={v} fix={fixMap[v.file]} />)}
                </div>
              );
            })
          )}
        </div>
      )}

      {/* ── TEST CASES ── */}
      {tab === "tests" && (
        <div>
          {tests.length === 0 ? (
            <div style={{ padding: 48, textAlign: "center", border: "1px solid #1A1A1A", background: "#080808" }}>
              <p style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "#333" }}>
                · No test cases yet — run an analysis ·
              </p>
            </div>
          ) : tests.map(tc => <TestCard key={tc.id} tc={tc} />)}
        </div>
      )}

      {/* ── PATCHES ── */}
      {tab === "fixes" && (
        <div>
          {isRunning && scan.status === "fixing" && <PipelineConsole status={scan.status} name={scan.name} />}
          {fixes.length === 0 && !isRunning ? (
            <div style={{ padding: 48, textAlign: "center", border: "1px solid #1A1A1A", background: "#080808" }}>
              <p style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "#333" }}>
                · No patches applied yet — fix vulnerabilities first ·
              </p>
            </div>
          ) : (
            fixes.map(f => (
              <div key={f.path} style={{ marginBottom: 24 }}>
                <p style={{ fontFamily: "var(--font-mono)", fontSize: 11, color: "#555", marginBottom: 8, display: "flex", gap: 6 }}>
                  <span style={{ color: "#FF3B30" }}>›</span>{f.path}
                </p>
                <div style={{ background: "#050505", border: "1px solid #1A1A1A", padding: "12px 14px", maxHeight: 400, overflowY: "auto" }}>
                  <DiffViewer diff={f.diff} />
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* ── ARCHITECTURE ── */}
      {tab === "arch" && (
        <div>
          {!scan.architecture_summary ? (
            <div style={{ padding: 48, textAlign: "center", border: "1px solid #1A1A1A", background: "#080808" }}>
              <p style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "#333" }}>
                · Architecture summary available after analysis ·
              </p>
            </div>
          ) : (
            <div style={{
              background: "#090909", border: "1px solid #1A1A1A",
              padding: 28, lineHeight: 1.8, color: "#777", fontSize: 15,
            }}>{scan.architecture_summary}</div>
          )}
        </div>
      )}

    </div>
  );
}

function PipelineConsole({ status, name }) {
  const steps = status === "analyzing"
    ? ["Reading file tree…", "Parsing AST & dependencies…", "Running OWASP Top 10 checks…", "Detecting secret leaks…", "Generating test cases…"]
    : ["Loading affected files…", "Generating patches via LLM…", "Applying diffs…", "Verifying output…"];

  return (
    <div style={{
      border: "1px solid #1A1A1A", borderLeft: "3px solid #FF3B30",
      background: "#080808", padding: "16px 20px", marginBottom: 24,
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
        <span style={{ width: 6, height: 6, borderRadius: "50%", background: "#FF3B30", boxShadow: "0 0 6px #FF3B30" }} />
        <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, fontWeight: 700, letterSpacing: "0.18em", color: "#FF3B30" }}>
          {status === "analyzing" ? "ANALYSIS IN PROGRESS" : "AUTO-REMEDIATION IN PROGRESS"}
        </span>
        <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "#333" }}>· {name}</span>
      </div>
      {steps.map((s, i) => (
        <div key={i} style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
          {i === 0
            ? <span className="spinner" style={{ width: 8, height: 8 }} />
            : <span style={{ width: 8, height: 8, borderRadius: "50%", border: "1px solid #2A2A2A" }} />}
          <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, color: i === 0 ? "#F0F0F0" : "#333" }}>{s}</span>
        </div>
      ))}
    </div>
  );
}
