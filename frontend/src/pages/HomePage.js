import React, { useState, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { fetchScans, uploadZip, cloneGithub, deleteScan } from "../api";

// ─── tiny helpers ──────────────────────────────────────────

function SevChip({ s }) {
  const cls = { critical: "chip-critical", high: "chip-high", medium: "chip-medium", low: "chip-low" };
  return <span className={`chip ${cls[s] || "chip-low"}`}>{s?.toUpperCase()}</span>;
}

function SevBar({ vulns = [] }) {
  const c = { critical: 0, high: 0, medium: 0, low: 0 };
  vulns.forEach(v => { const s = (v.severity || "low").toLowerCase(); if (s in c) c[s]++; });
  const t = vulns.length; if (!t) return null;
  const cols = { critical: "#FF3B30", high: "#FFCC00", medium: "#007AFF", low: "#333" };
  return (
    <div className="sev-bar">
      {Object.entries(c).map(([s, n]) => n
        ? <div key={s} style={{ flex: n, background: cols[s] }} /> : null)}
    </div>
  );
}

function statusLabel(st) {
  return { uploaded: "UPLOADED", analyzing: "ANALYZING", completed: "ANALYZED",
           fixing: "FIXING", fixed: "FIXED", error: "ERROR" }[st] || st.toUpperCase();
}
function statusColor(st) {
  return { uploaded: "#007AFF", analyzing: "#FFCC00", completed: "#00CC44",
           fixing: "#FFCC00", fixed: "#00CC44", error: "#FF3B30" }[st] || "#888";
}

// ─── HomePage ──────────────────────────────────────────────

export default function HomePage() {
  const navigate = useNavigate();
  const qc = useQueryClient();

  // upload state
  const [file, setFile]         = useState(null);
  const [ghUrl, setGhUrl]       = useState("");
  const [projName, setProjName] = useState("");
  const [loading, setLoading]   = useState(null); // "zip" | "github"
  const [err, setErr]           = useState("");
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef();

  // pipeline stage animation (driven by last active scan)
  const STAGES = [
    { n: "01", label: "Ingesting",           sub: "unpack · map file tree" },
    { n: "02", label: "Contextual Analysis", sub: "architecture · deps · flows" },
    { n: "03", label: "Static Analysis",     sub: "OWASP · CWE · secrets · logic" },
    { n: "04", label: "Test Synthesis",      sub: "positive · negative · security" },
    { n: "05", label: "Vulnerability Report",sub: "severity · remediation" },
  ];

  const { data: scans = [] } = useQuery({
    queryKey: ["scans"],
    queryFn: fetchScans,
    refetchInterval: 4000,
  });

  // find any actively-running scan
  const running = scans.find(s => s.status === "analyzing" || s.status === "fixing");
  const activeStage = running
    ? (running.status === "analyzing" ? 2 : 4)
    : -1; // -1 = standby

  const doUpload = async (type) => {
    setErr(""); setLoading(type);
    try {
      let scan;
      if (type === "zip") {
        if (!file) { setErr("Select a .zip file first."); setLoading(null); return; }
        scan = await uploadZip(file, projName || undefined);
      } else {
        if (!ghUrl.trim()) { setErr("Enter a GitHub URL first."); setLoading(null); return; }
        scan = await cloneGithub(ghUrl.trim(), projName || undefined);
      }
      qc.invalidateQueries(["scans"]);
      navigate(`/scan/${scan.id}`);
    } catch (e) {
      setErr(e?.response?.data?.detail || e.message || "Upload failed");
      setLoading(null);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault(); setDragging(false);
    const f = e.dataTransfer.files[0];
    if (f?.name.endsWith(".zip")) { setFile(f); if (!projName) setProjName(f.name.replace(/\.zip$/i, "")); }
  };

  const handleDelete = async (e, id) => {
    e.stopPropagation();
    if (!window.confirm("Delete this scan?")) return;
    await deleteScan(id);
    qc.invalidateQueries(["scans"]);
  };

  // terminal log lines (dynamic based on state)
  const logLines = running
    ? [
        `> sentinelai agent ${running.status} · scan-id: ${running.id?.slice(0,8)}`,
        `> target: ${running.name} · ${running.file_count} files · ${running.total_lines?.toLocaleString()} lines`,
        `> model: anthropic/claude-sonnet-4.6 · streaming`,
      ]
    : [
        "> sentinelai agent standby · awaiting ingest",
        "> scan sandbox ready · isolated fs @ /uploads",
        "> model: anthropic/claude-sonnet-4.6 · streaming",
      ];

  return (
    <div>

      {/* ══════════════════════════════════════════════
          HERO SECTION
      ══════════════════════════════════════════════ */}
      <div style={{ padding: "72px 0 64px", borderBottom: "1px solid #1A1A1A" }}>
        <div className="page-wrap">
          <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: 60, alignItems: "start" }}>

            {/* LEFT */}
            <div>
              {/* tag line */}
              <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 28 }}>
                <div style={{ width: 36, height: 1, background: "#444" }} />
                <span className="label-tag">
                  Autonomous <span className="sep">·</span> Agentic <span className="sep">·</span> Adversarial
                </span>
              </div>

              {/* headline */}
              <h1 className="hero-h1" style={{ marginBottom: 28 }}>
                Ship Code With<br />
                <span className="red">Zero</span><br />
                Vulnerabilities.
              </h1>

              {/* description */}
              <p style={{ color: "#888", fontSize: 15, lineHeight: 1.7, maxWidth: 480, marginBottom: 36 }}>
                SentinelAI is an autonomous security & QA testing agent. It ingests your codebase,
                maps every logic flow, generates a forensic vulnerability report against OWASP &
                CWE, then{" "}
                <span style={{ color: "#007AFF" }}>rewrites the flaws for you — on one click.</span>
              </p>

              {/* stat boxes */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 1, border: "1px solid #1E1E1E" }}>
                {[
                  { tag: "OWASP TOP 10", val: "10 / 10" },
                  { tag: "SAST + LLM",   val: "hybrid" },
                  { tag: "MODEL",         val: "claude-sonnet-4.6" },
                  { tag: "INGEST",        val: ".zip / github" },
                ].map((s, i) => (
                  <div key={i} style={{
                    padding: "12px 14px",
                    background: "#0D0D0D",
                    borderRight: i < 3 ? "1px solid #1E1E1E" : "none",
                  }}>
                    <div style={{
                      fontFamily: "var(--font-mono)", fontSize: 9, fontWeight: 600,
                      letterSpacing: "0.16em", textTransform: "uppercase",
                      color: i === 0 ? "#FF3B30" : "#555", marginBottom: 4,
                    }}>◆ {s.tag}</div>
                    <div style={{
                      fontFamily: "var(--font-mono)", fontSize: 13, fontWeight: 700,
                      color: "#F0F0F0",
                    }}>{s.val}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* RIGHT */}
            <div style={{ display: "flex", flexDirection: "column", gap: 32 }}>
              {/* Doctrine */}
              <div>
                <p className="label-tag" style={{ marginBottom: 16 }}>Doctrine</p>
                <blockquote style={{
                  fontFamily: "var(--font-body)", fontSize: 17, fontWeight: 600,
                  color: "#F0F0F0", lineHeight: 1.5, fontStyle: "italic",
                  borderLeft: "none",
                }}>
                  "Every line of code is guilty until proven safe."
                </blockquote>
                <p className="label-tag" style={{ marginTop: 10 }}>— SentinelAI Operating Principle</p>
              </div>

              {/* Pipeline */}
              <div>
                <p className="label-tag" style={{ marginBottom: 14 }}>Pipeline</p>
                <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                  {[
                    "ingest → context → SAST",
                    "test-gen → simulate → verify",
                    "patch → diff → re-verify",
                  ].map((l, i) => (
                    <div key={i} style={{
                      fontFamily: "var(--font-mono)", fontSize: 12, color: "#666",
                      display: "flex", gap: 8,
                    }}>
                      <span style={{ color: "#FF3B30" }}>›</span>{l}
                    </div>
                  ))}
                </div>
              </div>
            </div>

          </div>
        </div>
      </div>

      {/* ══════════════════════════════════════════════
          SECTION 01 · INGEST
      ══════════════════════════════════════════════ */}
      <div className="section">
        <div className="page-wrap">

          {/* section header */}
          <p className="label-tag" style={{ marginBottom: 14 }}>
            01 <span className="sep">·</span> Ingest
          </p>
          <h2 className="section-title" style={{ marginBottom: 48 }}>
            Give SentinelAI a Target.
          </h2>

          {/* optional project name */}
          <div style={{ marginBottom: 24, maxWidth: 400 }}>
            <p className="label-tag" style={{ marginBottom: 7 }}>Project name (optional)</p>
            <input
              className="input"
              data-testid="project-name-input"
              placeholder="my-app"
              value={projName}
              onChange={e => setProjName(e.target.value)}
            />
          </div>

          {/* error */}
          {err && (
            <div style={{
              display: "flex", gap: 8, alignItems: "center",
              background: "#3B0A0A", border: "1px solid #801D18",
              padding: "9px 14px", marginBottom: 20, maxWidth: 760,
            }}>
              <span style={{ color: "#FF3B30", fontFamily: "var(--font-mono)", fontSize: 12 }}>✕ {err}</span>
            </div>
          )}

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>

            {/* ── ZIP DROP ── */}
            <div
              className="card card-dashed"
              data-testid="drop-zone"
              style={{
                padding: "40px 32px",
                textAlign: "center",
                cursor: "pointer",
                background: dragging ? "rgba(255,59,48,0.04)" : "#0A0A0A",
                borderColor: dragging ? "#FF3B30" : file ? "#FF3B30" : "#2A2A2A",
                transition: "border-color 150ms, background 150ms",
              }}
              onClick={() => fileRef.current?.click()}
              onDragOver={e => { e.preventDefault(); setDragging(true); }}
              onDragLeave={() => setDragging(false)}
              onDrop={handleDrop}
            >
              <input ref={fileRef} type="file" accept=".zip" data-testid="file-input"
                style={{ display: "none" }}
                onChange={e => {
                  const f = e.target.files[0];
                  if (f) { setFile(f); if (!projName) setProjName(f.name.replace(/\.zip$/i, "")); }
                }} />

              {/* icon */}
              <div style={{
                width: 44, height: 44, margin: "0 auto 20px",
                display: "flex", alignItems: "center", justifyContent: "center",
                background: "rgba(255,59,48,0.1)", border: "1px solid rgba(255,59,48,0.25)",
              }}>
                <span style={{ fontFamily: "var(--font-mono)", fontSize: 20, color: "#FF3B30" }}>⊞</span>
              </div>

              <p className="label-tag" style={{ marginBottom: 10, letterSpacing: "0.18em" }}>
                Ingest <span className="sep">·</span> Codebase
              </p>

              {file ? (
                <>
                  <p style={{ fontSize: 20, fontWeight: 700, color: "#FF3B30", letterSpacing: "-0.01em" }}>
                    {file.name}
                  </p>
                  <p style={{ color: "#555", fontSize: 12, marginTop: 6, fontFamily: "var(--font-mono)" }}>
                    {(file.size / 1024 / 1024).toFixed(2)} MB — click to replace
                  </p>
                </>
              ) : (
                <>
                  <p style={{ fontSize: 22, fontWeight: 700, color: "#FF3B30", letterSpacing: "-0.01em" }}>
                    Drop <span style={{ fontFamily: "var(--font-mono)" }}>.zip</span> archive
                  </p>
                  <p style={{ color: "#555", fontSize: 13, marginTop: 8, lineHeight: 1.6 }}>
                    or click to browse — the agent maps every file, dependency,
                    and entry-point before it begins forensic analysis.
                  </p>
                </>
              )}

              <div style={{ marginTop: 20, borderTop: "1px solid #1E1E1E", paddingTop: 16 }}>
                <p className="label-tag" style={{ fontSize: 9 }}>
                  Max 200KB/file <span className="sep">·</span> ignores .git <span className="sep">·</span> node_modules
                </p>
              </div>

              <button
                className="btn"
                data-testid="upload-zip-btn"
                disabled={!!loading}
                style={{ marginTop: 16, width: "100%", justifyContent: "center" }}
                onClick={e => { e.stopPropagation(); doUpload("zip"); }}
              >
                {loading === "zip"
                  ? <><span className="spinner" /> Uploading…</>
                  : "⊞ Ingest ZIP"}
              </button>
            </div>

            {/* ── GITHUB ── */}
            <div className="card" style={{ padding: "32px", background: "#0A0A0A" }}>
              {/* icon */}
              <div style={{
                width: 44, height: 44, marginBottom: 20,
                display: "flex", alignItems: "center", justifyContent: "center",
                background: "rgba(255,59,48,0.1)", border: "1px solid rgba(255,59,48,0.25)",
              }}>
                <span style={{ fontFamily: "var(--font-mono)", fontSize: 18, color: "#FF3B30" }}>⌥</span>
              </div>

              <p className="label-tag" style={{ marginBottom: 10, letterSpacing: "0.18em" }}>
                Ingest <span className="sep">·</span> GitHub
              </p>
              <h3 style={{
                fontSize: 22, fontWeight: 700, color: "#F0F0F0",
                letterSpacing: "-0.01em", marginBottom: 10,
              }}>Paste public repo URL</h3>
              <p style={{ color: "#666", fontSize: 13, lineHeight: 1.6, marginBottom: 24 }}>
                Shallow-clone any public GitHub repository directly into the SentinelAI sandbox.
              </p>

              <input
                className="input"
                data-testid="github-url-input"
                placeholder="https://github.com/owner/repo"
                value={ghUrl}
                onChange={e => setGhUrl(e.target.value)}
                onKeyDown={e => e.key === "Enter" && doUpload("github")}
                style={{ marginBottom: 14 }}
              />

              <button
                className="btn btn-red"
                data-testid="github-ingest-btn"
                disabled={!!loading}
                onClick={() => doUpload("github")}
              >
                {loading === "github"
                  ? <><span className="spinner" /> Cloning…</>
                  : "⌥ Ingest Repository"}
              </button>
            </div>

          </div>
        </div>
      </div>

      {/* ══════════════════════════════════════════════
          SECTION 02 · PIPELINE
      ══════════════════════════════════════════════ */}
      <div className="section">
        <div className="page-wrap">
          <p className="label-tag" style={{ marginBottom: 14 }}>
            02 <span className="sep">·</span> The Anti-Gravity Pipeline
          </p>
          <h2 className="section-title" style={{ marginBottom: 32 }}>
            Five Autonomous Stages.
          </h2>

          {/* Console box */}
          <div style={{ border: "1px solid #222", background: "#080808" }}>
            {/* console header */}
            <div style={{
              display: "flex", justifyContent: "space-between", alignItems: "center",
              padding: "10px 16px",
              borderBottom: "1px solid #1A1A1A",
              background: "#0D0D0D",
            }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ color: "#FF3B30", fontSize: 10 }}>■</span>
                <span style={{
                  fontFamily: "var(--font-mono)", fontSize: 10, fontWeight: 700,
                  letterSpacing: "0.18em", textTransform: "uppercase", color: "#888",
                }}>Agent Console <span style={{ color: "#333" }}>·</span> Live</span>
              </div>
              <span style={{
                fontFamily: "var(--font-mono)", fontSize: 10, fontWeight: 700,
                letterSpacing: "0.16em", textTransform: "uppercase",
                color: running ? "#FFCC00" : "#333",
              }}>
                {running ? "● ACTIVE" : "STANDBY"}
              </span>
            </div>

            {/* stages */}
            <div style={{
              display: "grid", gridTemplateColumns: "repeat(5, 1fr)",
              borderBottom: "1px solid #1A1A1A",
            }}>
              {STAGES.map((st, i) => {
                const isDone   = i < activeStage;
                const isActive = i === activeStage;
                return (
                  <div key={i} style={{
                    padding: "16px 16px",
                    borderRight: i < 4 ? "1px solid #1A1A1A" : "none",
                    background: isActive ? "rgba(255,59,48,0.04)" : "transparent",
                    borderLeft: isActive ? "2px solid #FF3B30" : "2px solid transparent",
                    transition: "all 200ms",
                  }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 10 }}>
                      <span className={`stage-dot ${isDone ? "done" : isActive ? "active" : ""}`} />
                      <span style={{
                        fontFamily: "var(--font-mono)", fontSize: 10, fontWeight: 700,
                        letterSpacing: "0.1em", color: isDone ? "#00CC44" : isActive ? "#FF3B30" : "#333",
                      }}>{st.n}</span>
                    </div>
                    <p style={{
                      fontFamily: "var(--font-mono)", fontSize: 12, fontWeight: 700,
                      color: isDone ? "#00CC44" : isActive ? "#F0F0F0" : "#555",
                      marginBottom: 4,
                    }}>{st.label}</p>
                    <p style={{
                      fontFamily: "var(--font-mono)", fontSize: 10,
                      color: isDone ? "#006622" : isActive ? "#666" : "#2A2A2A",
                    }}>{st.sub}</p>
                  </div>
                );
              })}
            </div>

            {/* terminal log */}
            <div style={{ padding: "14px 16px", display: "flex", flexDirection: "column", gap: 4 }}>
              {logLines.map((l, i) => (
                <div key={i} style={{
                  fontFamily: "var(--font-mono)", fontSize: 11,
                  color: i === 0 ? "#888" : "#444",
                  display: "flex", gap: 8,
                }}>
                  <span style={{ color: "#FF3B30" }}>›</span>{l}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* ══════════════════════════════════════════════
          SECTION 03 · RECON HISTORY
      ══════════════════════════════════════════════ */}
      <div className="section" style={{ paddingBottom: 120 }}>
        <div className="page-wrap">
          <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", marginBottom: 14 }}>
            <p className="label-tag">
              03 <span className="sep">·</span> Recon History
            </p>
            <span style={{
              fontFamily: "var(--font-mono)", fontSize: 10, color: "#333",
              letterSpacing: "0.16em",
            }}>{scans.length} ENTRIES</span>
          </div>

          <h2 className="section-title" style={{ marginBottom: 32 }}>Past Scans</h2>

          {scans.length === 0 ? (
            <div style={{
              border: "1px solid #1A1A1A", padding: "48px 32px",
              textAlign: "center", background: "#080808",
            }}>
              <p style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "#333" }}>
                · No scans yet — ingest a codebase above ·
              </p>
            </div>
          ) : (
            <div style={{ border: "1px solid #1A1A1A" }}>
              {/* header */}
              <div style={{
                display: "grid", gridTemplateColumns: "1fr 100px 130px 140px 40px",
                padding: "8px 16px", background: "#0A0A0A",
                borderBottom: "1px solid #1A1A1A",
              }}>
                {["Target", "Status", "Findings", "Languages", ""].map((h, i) => (
                  <span key={i} className="label-tag" style={{ fontSize: 9 }}>{h}</span>
                ))}
              </div>

              {scans.map((scan, idx) => {
                const vulns = scan.vulnerabilities || [];
                const crit  = vulns.filter(v => v.severity === "critical").length;
                const color = statusColor(scan.status);
                return (
                  <div
                    key={scan.id}
                    data-testid={`scan-row-${scan.id}`}
                    onClick={() => navigate(`/scan/${scan.id}`)}
                    style={{
                      display: "grid", gridTemplateColumns: "1fr 100px 130px 140px 40px",
                      padding: "14px 16px", cursor: "pointer", alignItems: "center",
                      borderBottom: idx < scans.length - 1 ? "1px solid #141414" : "none",
                      background: "#0A0A0A", transition: "background 100ms",
                    }}
                    onMouseEnter={e => e.currentTarget.style.background = "#0F0F0F"}
                    onMouseLeave={e => e.currentTarget.style.background = "#0A0A0A"}
                  >
                    {/* name */}
                    <div>
                      <p style={{ fontWeight: 600, fontSize: 14, color: "#F0F0F0" }}>{scan.name}</p>
                      <p style={{ color: "#333", fontSize: 11, fontFamily: "var(--font-mono)", marginTop: 2 }}>
                        {scan.source_type === "github" ? "⌥" : "⊞"} {new Date(scan.created_at).toLocaleDateString()} · {scan.file_count || 0} files
                      </p>
                      <SevBar vulns={vulns} />
                    </div>

                    {/* status */}
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span style={{
                        width: 6, height: 6, borderRadius: "50%", background: color, flexShrink: 0,
                        boxShadow: `0 0 5px ${color}`,
                      }} />
                      <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color, fontWeight: 700 }}>
                        {statusLabel(scan.status)}
                      </span>
                    </div>

                    {/* findings */}
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {vulns.length > 0 ? (
                        <>
                          {crit > 0 && <SevChip s="critical" />}
                          <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "#555" }}>
                            {vulns.length} total
                          </span>
                        </>
                      ) : (
                        <span style={{ color: "#2A2A2A", fontFamily: "var(--font-mono)", fontSize: 11 }}>—</span>
                      )}
                    </div>

                    {/* languages */}
                    <div>
                      <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, color: "#555" }}>
                        {(scan.languages || []).slice(0, 2).join(", ") || "—"}
                      </span>
                    </div>

                    {/* delete */}
                    <button
                      data-testid={`delete-${scan.id}`}
                      onClick={e => handleDelete(e, scan.id)}
                      style={{
                        background: "transparent", border: "none", cursor: "pointer",
                        color: "#2A2A2A", fontSize: 14, padding: 4,
                        transition: "color 100ms",
                      }}
                      onMouseEnter={e => e.currentTarget.style.color = "#FF3B30"}
                      onMouseLeave={e => e.currentTarget.style.color = "#2A2A2A"}
                      title="Delete"
                    >✕</button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

    </div>
  );
}
