import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { Upload, Github, ArrowRight, AlertTriangle } from "lucide-react";
import { uploadZip, cloneGithub } from "../api";

export default function NewScanPage() {
  const [tab, setTab]           = useState("zip"); // zip | github
  const [file, setFile]         = useState(null);
  const [name, setName]         = useState("");
  const [githubUrl, setGithubUrl] = useState("");
  const [loading, setLoading]   = useState(false);
  const [error, setError]       = useState("");
  const navigate = useNavigate();
  const qc = useQueryClient();

  const handleDrop = (e) => {
    e.preventDefault();
    const f = e.dataTransfer.files[0];
    if (f) { setFile(f); setName(n => n || f.name.replace(/\.zip$/i, "")); }
  };

  const handleFile = (e) => {
    const f = e.target.files[0];
    if (f) { setFile(f); setName(n => n || f.name.replace(/\.zip$/i, "")); }
  };

  const submit = async () => {
    setError("");
    setLoading(true);
    try {
      let scan;
      if (tab === "zip") {
        if (!file) { setError("Please select a .zip file."); setLoading(false); return; }
        scan = await uploadZip(file, name || undefined);
      } else {
        if (!githubUrl.trim()) { setError("Please enter a GitHub URL."); setLoading(false); return; }
        scan = await cloneGithub(githubUrl.trim(), name || undefined);
      }
      qc.invalidateQueries(["scans"]);
      navigate(`/scan/${scan.id}`);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || "Upload failed");
      setLoading(false);
    }
  };

  return (
    <div style={{ maxWidth: 640, margin: "0 auto", padding: "48px 24px" }} className="fade-in">
      {/* Header */}
      <div style={{ marginBottom: 32 }}>
        <p className="label-mono" style={{ marginBottom: 8 }}>New Scan</p>
        <h1 style={{
          fontFamily: "'JetBrains Mono', monospace",
          fontSize: 28,
          fontWeight: 700,
          letterSpacing: "-0.02em",
          color: "#F5F5F5",
          lineHeight: 1.2,
        }}>
          Upload Your Codebase
        </h1>
        <p style={{ color: "#A3A3A3", marginTop: 8, fontSize: 14 }}>
          SentinelAI will autonomously scan for vulnerabilities and generate patches.
        </p>
      </div>

      {/* Tab switcher */}
      <div style={{ display: "flex", marginBottom: 24, borderBottom: "1px solid #2A2A2A" }}>
        {["zip", "github"].map(t => (
          <button
            key={t}
            data-testid={`tab-${t}`}
            onClick={() => setTab(t)}
            style={{
              padding: "10px 20px",
              background: "transparent",
              border: "none",
              borderBottom: tab === t ? "2px solid #FF3B30" : "2px solid transparent",
              color: tab === t ? "#F5F5F5" : "#A3A3A3",
              fontFamily: "'JetBrains Mono', monospace",
              fontSize: 11,
              fontWeight: 700,
              letterSpacing: "0.12em",
              textTransform: "uppercase",
              cursor: "pointer",
              display: "flex",
              alignItems: "center",
              gap: 6,
              transition: "color 120ms",
            }}
          >
            {t === "zip" ? <Upload size={13} /> : <Github size={13} />}
            {t === "zip" ? "ZIP Upload" : "GitHub"}
          </button>
        ))}
      </div>

      {/* Name field */}
      <div style={{ marginBottom: 16 }}>
        <label className="label-mono" style={{ display: "block", marginBottom: 6 }}>
          Project Name (optional)
        </label>
        <input
          className="input"
          data-testid="project-name-input"
          placeholder="my-awesome-app"
          value={name}
          onChange={e => setName(e.target.value)}
        />
      </div>

      {/* ZIP tab */}
      {tab === "zip" && (
        <div
          data-testid="drop-zone"
          onDragOver={e => e.preventDefault()}
          onDrop={handleDrop}
          style={{
            border: `1px dashed ${file ? "#FF3B30" : "#3A3A3A"}`,
            borderRadius: 0,
            padding: 48,
            textAlign: "center",
            cursor: "pointer",
            background: file ? "rgba(255,59,48,0.04)" : "#0D0D0D",
            transition: "all 150ms",
            marginBottom: 16,
            position: "relative",
          }}
          onClick={() => document.getElementById("file-input").click()}
        >
          <input
            id="file-input"
            type="file"
            accept=".zip"
            data-testid="file-input"
            style={{ display: "none" }}
            onChange={handleFile}
          />
          <Upload size={28} color={file ? "#FF3B30" : "#525252"} style={{ margin: "0 auto 12px" }} />
          {file ? (
            <>
              <p style={{ color: "#F5F5F5", fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }}>{file.name}</p>
              <p style={{ color: "#A3A3A3", fontSize: 12, marginTop: 4 }}>
                {(file.size / 1024 / 1024).toFixed(2)} MB — click to change
              </p>
            </>
          ) : (
            <>
              <p style={{ color: "#A3A3A3" }}>Drop your .zip here or click to browse</p>
              <p className="label-mono" style={{ marginTop: 8 }}>Max 50 MB</p>
            </>
          )}
        </div>
      )}

      {/* GitHub tab */}
      {tab === "github" && (
        <div style={{ marginBottom: 16 }}>
          <label className="label-mono" style={{ display: "block", marginBottom: 6 }}>
            Repository URL
          </label>
          <input
            className="input"
            data-testid="github-url-input"
            placeholder="https://github.com/owner/repo"
            value={githubUrl}
            onChange={e => setGithubUrl(e.target.value)}
          />
          <p style={{ color: "#525252", fontSize: 12, marginTop: 6, fontFamily: "'JetBrains Mono', monospace" }}>
            Public repos only. Clones the default branch (shallow).
          </p>
        </div>
      )}

      {/* Error */}
      {error && (
        <div style={{
          display: "flex", alignItems: "flex-start", gap: 8,
          background: "#3B0A0A", border: "1px solid #801D18",
          padding: "10px 14px", marginBottom: 16,
        }}>
          <AlertTriangle size={14} color="#FF3B30" style={{ marginTop: 1, flexShrink: 0 }} />
          <span style={{ color: "#FF3B30", fontSize: 13, fontFamily: "'JetBrains Mono', monospace" }}>{error}</span>
        </div>
      )}

      {/* Submit */}
      <button
        className="btn btn-primary"
        data-testid="submit-scan-btn"
        onClick={submit}
        disabled={loading}
        style={{ width: "100%", justifyContent: "center", padding: "12px 24px", fontSize: 13 }}
      >
        {loading ? (
          <><span className="spinner" /> Uploading…</>
        ) : (
          <><ArrowRight size={14} /> Start Security Scan</>
        )}
      </button>
    </div>
  );
}
