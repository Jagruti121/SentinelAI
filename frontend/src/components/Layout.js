import React from "react";
import { Outlet } from "react-router-dom";

export default function Layout() {
  return (
    <div style={{ display: "flex", flexDirection: "column", minHeight: "100vh" }}>
      <nav className="nav">
        <div className="nav-inner">
          <a href="/" className="nav-logo" style={{ textDecoration: "none" }}>
            <div className="nav-logo-box">S</div>
            <div className="nav-brand">
              <span className="nav-brand-name">SentinelAI</span>
              <span className="nav-brand-sub">Zero-Vuln Agent</span>
            </div>
          </a>
          <div className="nav-right">
            <span style={{ color: "#FF3B30", fontSize: 10 }}>◆</span>
            <span>v1.0 · claude-sonnet-4.6</span>
          </div>
        </div>
      </nav>
      <main style={{ flex: 1 }}>
        <Outlet />
      </main>
    </div>
  );
}
