import React, { useEffect, useState } from "react";
import { api, liveWsUrl, setCsrf } from "./api";

interface UserInfo {
  email: string;
  role: string;
  csrf_token: string;
}

interface Project {
  id: string;
  name: string;
}

interface AssessmentSummary {
  id: string;
  project_id: string;
  mode: string;
  status: string;
  created_at: string;
}

interface DraftIdentity {
  label: string;
  role: string;
  origin: string;
  auth_kind: "bearer" | "cookie";
  secretValue: string;
  ownedPaths: string;
}

export function App() {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [authTab, setAuthTab] = useState<"login" | "invite">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [inviteToken, setInviteToken] = useState("");
  const [error, setError] = useState("");

  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);
  const [newProjectName, setNewProjectName] = useState("");

  const [assessments, setAssessments] = useState<AssessmentSummary[]>([]);
  const [activeAssessment, setActiveAssessment] = useState<any | null>(null);
  const [detailTab, setDetailTab] = useState<
    "live" | "plan" | "hypotheses" | "findings" | "coverage" | "compare"
  >("live");

  // Creation form state
  const [mode, setMode] = useState<"dast" | "sast" | "combined">("dast");
  const [labHostsText, setLabHostsText] = useState("");
  const [originsText, setOriginsText] = useState("https://example.com");
  const [includeSubdomains, setIncludeSubdomains] = useState(false);
  const [excludedPaths, setExcludedPaths] = useState("/logout,/admin/delete");
  const [caps, setCaps] = useState<string[]>(["web_testing"]);
  const [hypothesesText, setHypothesesText] = useState("");
  const [toolsOnly, setToolsOnly] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [openApiFile, setOpenApiFile] = useState<File | null>(null);
  const [identities, setIdentities] = useState<DraftIdentity[]>([]);

  // Live assessment data
  const [events, setEvents] = useState<any[]>([]);
  const [plans, setPlans] = useState<any[]>([]);
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [correlations, setCorrelations] = useState<any[]>([]);
  const [coverage, setCoverage] = useState<any[]>([]);
  const [manualCookie, setManualCookie] = useState("");
  const [evidenceModal, setEvidenceModal] = useState<{ id: string; text: string } | null>(null);
  const [showRawLogs, setShowRawLogs] = useState(false);

  // Chatbot & 2-File Result UX
  const [chatStep, setChatStep] = useState<"mode" | "target" | "subdomains" | "lang" | "upload" | "auth" | "confirm">("mode");
  const [chatUrl, setChatUrl] = useState("");
  const [chatLang, setChatLang] = useState<"nodejs" | "php" | "python" | "auto">("auto");
  const [chatAuthType, setChatAuthType] = useState<"none" | "cookie" | "basic">("none");
  const [chatCookie, setChatCookie] = useState("");
  const [chatUser, setChatUser] = useState("");
  const [chatPass, setChatPass] = useState("");
  const [chatBusy, setChatBusy] = useState(false);
  const [resultFile, setResultFile] = useState<"steps" | "findings">("findings");

  // Comparison state
  const [compareBaseline, setCompareBaseline] = useState("");
  const [compareResult, setCompareResult] = useState<any | null>(null);

  // Admin invite + SysCheck PDF panel (no public health page)
  const [inviteEmail, setInviteEmail] = useState("");
  const [createdInvite, setCreatedInvite] = useState("");
  const [sysChecks, setSysChecks] = useState<Array<{ date: string; filename: string; bytes: number }>>([]);

  useEffect(() => {
    api<UserInfo>("/api/v1/auth/me")
      .then((u) => {
        setCsrf(u.csrf_token);
        setUser(u);
      })
      .catch(() => setUser(null));
  }, []);

  useEffect(() => {
    if (user) {
      refreshProjects();
      if (user.role === "admin") {
        refreshSysChecks();
      }
    }
  }, [user]);

  useEffect(() => {
    if (selectedProject) {
      refreshAssessments(selectedProject.id);
    }
  }, [selectedProject]);

  useEffect(() => {
    if (!activeAssessment) return;
    let closed = false;
    let lastSeq = 0;

    loadAssessmentArtifacts(activeAssessment.id);

    const ws = new WebSocket(liveWsUrl(activeAssessment.id, lastSeq));
    ws.onmessage = (ev) => {
      if (closed) return;
      const msg = JSON.parse(ev.data);
      if (msg.seq) {
        lastSeq = msg.seq;
        setEvents((prev) => (prev.some((x) => x.seq === msg.seq) ? prev : [...prev, msg]));
      }
      if (msg.type === "status" || msg.type === "terminal") {
        openAssessment(activeAssessment.id);
      }
    };
    return () => {
      closed = true;
      ws.close();
    };
  }, [activeAssessment?.id]);

  async function refreshProjects() {
    const list = await api<Project[]>("/api/v1/projects");
    setProjects(list);
    if (list.length > 0 && !selectedProject) {
      setSelectedProject(list[0]);
    }
  }

  async function refreshSysChecks() {
    try {
      const list = await api<Array<{ date: string; filename: string; bytes: number }>>("/api/v1/admin/syschecks");
      setSysChecks(list);
    } catch {
      setSysChecks([]);
    }
  }

  async function handleRunSysCheck() {
    await api("/api/v1/admin/syschecks/run", { method: "POST" });
    await refreshSysChecks();
  }

  async function refreshAssessments(pid: string) {
    const list = await api<AssessmentSummary[]>(`/api/v1/assessments?project_id=${pid}`);
    setAssessments(list);
  }

  async function openAssessment(aid: string) {
    const detail = await api(`/api/v1/assessments/${aid}`);
    setActiveAssessment(detail);
    if (["completed", "failed", "cancelled"].includes(detail.status)) {
      setDetailTab("findings");
    }
    await loadAssessmentArtifacts(aid);
  }

  async function loadAssessmentArtifacts(aid: string) {
    const [ev, pl, hp, fd, cr, cv] = await Promise.all([
      api<any[]>(`/api/v1/assessments/${aid}/events`),
      api<any[]>(`/api/v1/assessments/${aid}/plan`),
      api<any[]>(`/api/v1/assessments/${aid}/hypotheses`).catch(() => []),
      api<any[]>(`/api/v1/assessments/${aid}/findings`),
      api<any[]>(`/api/v1/assessments/${aid}/correlations`),
      api<any[]>(`/api/v1/assessments/${aid}/coverage`),
    ]);
    setEvents(ev);
    setPlans(pl);
    setHypotheses(hp);
    setFindings(fd);
    setCorrelations(cr);
    setCoverage(cv);
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const u = await api<UserInfo>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      setCsrf(u.csrf_token);
      setUser(u);
      setPassword("");
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleAcceptInvite(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const u = await api<UserInfo>("/api/v1/auth/accept-invite", {
        method: "POST",
        body: JSON.stringify({ token: inviteToken, password }),
      });
      setCsrf(u.csrf_token);
      setUser(u);
      setPassword("");
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleLogout() {
    await api("/api/v1/auth/logout", { method: "POST" });
    setUser(null);
    setActiveAssessment(null);
  }

  async function handleCreateProject(e: React.FormEvent) {
    e.preventDefault();
    if (!newProjectName.trim()) return;
    const p = await api<Project>("/api/v1/projects", {
      method: "POST",
      body: JSON.stringify({ name: newProjectName.trim() }),
    });
    setNewProjectName("");
    await refreshProjects();
    setSelectedProject(p);
  }

  function addDraftIdentity() {
    const defaultOrigin = originsText.split(",")[0]?.trim() || "https://example.com";
    setIdentities((prev) => [
      ...prev,
      { label: `user-${prev.length + 1}`, role: "user", origin: defaultOrigin, auth_kind: "bearer", secretValue: "", ownedPaths: "" },
    ]);
  }

  function updateIdentity(idx: number, patch: Partial<DraftIdentity>) {
    setIdentities((prev) => prev.map((it, i) => (i === idx ? { ...it, ...patch } : it)));
  }

  function removeIdentity(idx: number) {
    setIdentities((prev) => prev.filter((_, i) => i !== idx));
  }

  function downloadFile(filename: string, content: string, mime = "text/plain;charset=utf-8") {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function buildStepsText(): string {
    const lines = [
      `SPIDER Execution Steps Log`,
      `Assessment: ${activeAssessment?.id || ""}`,
      `Mode: ${activeAssessment?.mode || ""} | Status: ${activeAssessment?.status || ""}`,
      `============================================================`,
      "",
    ];
    events.forEach((ev) => {
      lines.push(`[#${ev.seq}] ${ev.type}${ev.data ? " -> " + JSON.stringify(ev.data) : ""}`);
    });
    if (coverage.length) {
      lines.push("", "Capability Coverage:", "--------------------");
      coverage.forEach((c) => {
        lines.push(`- ${c.capability}: ${c.outcome}${c.reason ? " (" + c.reason + ")" : ""}`);
      });
    }
    return lines.join("\n");
  }

  function buildFindingsMarkdown(): string {
    const lines = [
      `# SPIDER Security Findings & Remediation`,
      `Assessment: ${activeAssessment?.id || ""} (${activeAssessment?.mode || ""})`,
      "",
    ];
    if (!findings.length) {
      lines.push("No findings recorded yet.");
      return lines.join("\n");
    }
    findings.forEach((f, idx) => {
      lines.push(`## ${idx + 1}. [${f.status}] ${f.title} (${f.cwe || ""})`);
      const unique = Array.from(
        new Map(
          (f.instances || [])
            .filter((i: any) => i.status !== "False Positive")
            .map((i: any) => [JSON.stringify([i.location?.url, i.location?.file, i.location?.param, i.detail]), i])
        ).values()
      ) as any[];
      unique.forEach((i: any) => {
        const target = i.location?.url || `${i.location?.file}:${i.location?.line}`;
        lines.push(`- **Target / Path:** \`${i.location?.method || "GET"} ${target}\`${i.location?.param ? ` (param: \`${i.location.param}\`)` : ""}`);
        lines.push(`  - **Detail:** ${i.detail}`);
        if (i.location?.probe?.payload) {
          lines.push(`  - **Payload:** \`${i.location.probe.payload}\``);
        }
        if (i.location?.probe?.observed) {
          lines.push(`  - **Observed:** ${i.location.probe.observed}`);
        }
      });
      if (f.remediation?.summary) {
        lines.push(`- **Remediation (How to Fix):** ${f.remediation.summary}`);
      }
      lines.push("");
    });
    return lines.join("\n");
  }

  function resetChat() {
    setActiveAssessment(null);
    setChatStep("mode");
    setChatUrl("");
    setChatLang("auto");
    setIncludeSubdomains(false);
    setChatAuthType("none");
    setChatCookie("");
    setChatUser("");
    setChatPass("");
    setZipFile(null);
    setError("");
  }

  async function startChatScan() {
    if (!selectedProject) return;
    setError("");
    setChatBusy(true);
    try {
      let sourceUploadId: string | undefined;
      if (mode === "sast" || mode === "combined") {
        if (!zipFile) throw new Error("Please upload a .zip source archive for SAST.");
        const fd = new FormData();
        fd.append("file", zipFile);
        const up = await api<{ id: string }>(`/api/v1/uploads?project_id=${selectedProject.id}`, {
          method: "POST",
          body: fd,
        });
        sourceUploadId = up.id;
      }
      const payload: any = {
        project_id: selectedProject.id,
        mode,
        capabilities: ["web_testing", "callback_testing", "sqli_proof"],
        tools_only: false,
        authorized: true,
        source_upload_id: sourceUploadId,
        user_hypotheses: chatLang !== "auto" ? [`Target language/stack: ${chatLang}`] : [],
      };
      if (mode === "dast" || mode === "combined") {
        const parsed = new URL(chatUrl.trim());
        const host = parsed.hostname;
        const isLocal = host === "127.0.0.1" || host === "localhost" || host.startsWith("192.168.") || host.startsWith("10.");
        payload.scope = {
          origins: [parsed.origin],
          include_subdomains: includeSubdomains,
          allow_lab_private: isLocal ? [host] : [],
          excluded_paths: ["/logout", "/admin/delete", "/vulnerabilities/csrf/", "/setup.php"],
        };
        if (chatAuthType === "cookie" && chatCookie.trim()) {
          payload.identities = [{
            label: "chat-session",
            role: "user",
            origin: parsed.origin,
            auth_kind: "cookie",
            secret: { cookie: chatCookie.trim() },
            owned_paths: [],
          }];
        } else if (chatAuthType === "basic" && chatUser.trim()) {
          payload.identities = [{
            label: "chat-basic",
            role: "user",
            origin: parsed.origin,
            auth_kind: "basic",
            secret: { username: chatUser.trim(), password: chatPass },
            owned_paths: [],
          }];
        }
      }
      const created = await api<{ id: string }>("/api/v1/assessments", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      await api(`/api/v1/assessments/${created.id}/start`, { method: "POST" });
      setChatCookie("");
      setChatPass("");
      await refreshAssessments(selectedProject.id);
      await openAssessment(created.id);
      setResultFile("steps");
    } catch (err: any) {
      setError(err.message);
    } finally {
      setChatBusy(false);
    }
  }

  async function handleCreateAssessment(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedProject) return;
    setError("");
    try {
      let sourceUploadId: string | undefined;
      let openApiUploadId: string | undefined;
      if (mode === "sast" || mode === "combined") {
        if (!zipFile) throw new Error("SAST requires a source archive (.zip)");
        const fd = new FormData();
        fd.append("file", zipFile);
        const up = await api<{ id: string }>(`/api/v1/uploads?project_id=${selectedProject.id}`, {
          method: "POST",
          body: fd,
        });
        sourceUploadId = up.id;
      }
      if (openApiFile && (mode === "dast" || mode === "combined")) {
        const fd = new FormData();
        fd.append("file", openApiFile);
        const up = await api<{ id: string }>(`/api/v1/uploads?project_id=${selectedProject.id}`, {
          method: "POST",
          body: fd,
        });
        openApiUploadId = up.id;
      }
      const payload: any = {
        project_id: selectedProject.id,
        mode,
        capabilities: caps,
        tools_only: toolsOnly,
        authorized,
        source_upload_id: sourceUploadId,
        openapi_upload_id: openApiUploadId,
        user_hypotheses: hypothesesText.split("\n").map((x) => x.trim()).filter(Boolean),
      };
      if (mode === "dast" || mode === "combined") {
        payload.scope = {
          origins: originsText.split(",").map((s) => s.trim()).filter(Boolean).map((s) => new URL(s).origin),
          include_subdomains: includeSubdomains,
          allow_lab_private: labHostsText.split(",").map((s) => s.trim()).filter(Boolean),
          excluded_paths: excludedPaths.split(",").map((s) => s.trim()).filter(Boolean),
        };
        payload.identities = identities
          .filter((i) => i.secretValue.trim())
          .map((i) => ({
            label: i.label,
            role: i.role,
            origin: i.origin,
            auth_kind: i.auth_kind,
            secret: i.auth_kind === "bearer" ? { token: i.secretValue } : { cookie: i.secretValue },
            owned_paths: i.ownedPaths.split(",").map((p) => p.trim()).filter(Boolean),
          }));
      }
      const created = await api<{ id: string }>("/api/v1/assessments", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      // Wipe ephemeral secret inputs from browser state immediately after submission
      setIdentities([]);
      await refreshAssessments(selectedProject.id);
      await openAssessment(created.id);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function sendLifecycleCommand(action: "start" | "pause" | "resume" | "cancel") {
    if (!activeAssessment) return;
    setError("");
    try {
      await api(`/api/v1/assessments/${activeAssessment.id}/${action}`, { method: "POST" });
      await openAssessment(activeAssessment.id);
      if (selectedProject) await refreshAssessments(selectedProject.id);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleRespondInput(reqId: string, action: "answer" | "approve" | "skip" | "deny") {
    if (!activeAssessment) return;
    setError("");
    try {
      await api(`/api/v1/assessments/${activeAssessment.id}/input`, {
        method: "POST",
        body: JSON.stringify({
          request_id: reqId,
          action,
          data: manualCookie ? { cookie: manualCookie } : {},
        }),
      });
      setManualCookie("");
      await openAssessment(activeAssessment.id);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleRerun() {
    if (!activeAssessment) return;
    setError("");
    try {
      const cloned = await api<{ id: string }>(
        `/api/v1/assessments/${activeAssessment.id}/rerun?authorized=true`,
        { method: "POST" }
      );
      if (selectedProject) await refreshAssessments(selectedProject.id);
      await openAssessment(cloned.id);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleViewEvidence(eid: string) {
    if (!activeAssessment) return;
    const text = await api<string>(`/api/v1/assessments/${activeAssessment.id}/evidence/${eid}`);
    setEvidenceModal({ id: eid, text });
  }

  async function handleRunComparison(e: React.FormEvent) {
    e.preventDefault();
    if (!activeAssessment || !compareBaseline) return;
    setError("");
    try {
      const res = await api("/api/v1/comparisons", {
        method: "POST",
        body: JSON.stringify({ baseline_id: compareBaseline, current_id: activeAssessment.id }),
      });
      setCompareResult(res);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleCreateInvite(e: React.FormEvent) {
    e.preventDefault();
    const res = await api<{ token: string }>("/api/v1/auth/invites", {
      method: "POST",
      body: JSON.stringify({ email: inviteEmail }),
    });
    setCreatedInvite(res.token);
    setInviteEmail("");
  }

  function toggleCap(c: string) {
    setCaps((prev) => (prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]));
  }

  if (!user) {
    return (
      <main style={{ maxWidth: 460, margin: "4rem auto" }}>
        <div className="card">
          <h1 className="brand">SPIDER // AUTH</h1>
          <div className="tabs">
            <button onClick={() => setAuthTab("login")}>Sign In</button>
            <button className="secondary" onClick={() => setAuthTab("invite")}>Accept Invite</button>
          </div>
          {error && <div className="err">{error}</div>}
          {authTab === "login" ? (
            <form onSubmit={handleLogin}>
              <label>Email</label>
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
              <label>Password</label>
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
              <button type="submit">Authenticate</button>
            </form>
          ) : (
            <form onSubmit={handleAcceptInvite}>
              <label>Single-Use Invite Token</label>
              <input value={inviteToken} onChange={(e) => setInviteToken(e.target.value)} required />
              <label>Set Password (min 12 chars)</label>
              <input type="password" minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} required />
              <button type="submit">Activate Account</button>
            </form>
          )}
        </div>
      </main>
    );
  }

  const pendingInputs = (activeAssessment?.input_requests || []).filter((r: any) => r.status === "pending");

  return (
    <div>
      <header>
        <div className="brand">SPIDER // AI ASSISTANT PENTESTER</div>
        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
          <span>{user.email} ({user.role}) </span>
          <button className="secondary" onClick={handleLogout}>Sign Out</button>
        </div>
      </header>

      <div className="layout">
        <aside>
          <h3>Projects</h3>
          <form onSubmit={handleCreateProject}>
            <input
              placeholder="New project name"
              value={newProjectName}
              onChange={(e) => setNewProjectName(e.target.value)}
            />
            <button type="submit">+ Create Project</button>
          </form>
          <ul style={{ listStyle: "none", padding: 0 }}>
            {projects.map((p) => (
              <li key={p.id} style={{ marginBottom: "0.4rem" }}>
                <button
                  className={selectedProject?.id === p.id ? "" : "secondary"}
                  style={{ width: "100%", textAlign: "left" }}
                  onClick={() => {
                    setSelectedProject(p);
                    setActiveAssessment(null);
                  }}
                >
                  {p.name}
                </button>
              </li>
            ))}
          </ul>

          {selectedProject && (
            <div style={{ marginTop: "1.25rem" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.5rem" }}>
                <h3 style={{ margin: 0 }}>Scans</h3>
                <button onClick={resetChat}>+ New</button>
              </div>
              <ul style={{ listStyle: "none", padding: 0 }}>
                {assessments.map((a) => (
                  <li key={a.id} style={{ marginBottom: "0.35rem" }}>
                    <button
                      className={activeAssessment?.id === a.id ? "" : "secondary"}
                      style={{ width: "100%", textAlign: "left", fontSize: "0.85rem" }}
                      onClick={() => openAssessment(a.id)}
                    >
                      {a.mode.toUpperCase()} &middot; {a.status} &middot; {a.id.slice(0, 6)}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {user.role === "admin" && (
            <details style={{ marginTop: "1.5rem" }}>
              <summary style={{ cursor: "pointer", color: "var(--muted)", fontSize: "0.85rem" }}>
                Admin Tools (SysCheck)
              </summary>
              <div className="card" style={{ marginTop: "0.75rem" }}>
                <h3>SysCheck PDF Archive</h3>
                <button className="secondary" onClick={handleRunSysCheck}>Generate Today&apos;s PDF</button>
                <ul style={{ listStyle: "none", padding: 0, fontSize: "0.82rem" }}>
                  {sysChecks.slice(0, 5).map((sc) => (
                    <li key={`${sc.date}/${sc.filename}`} style={{ marginTop: "0.35rem" }}>
                      <a
                        href={`/api/v1/admin/syschecks/${sc.date}/${sc.filename}`}
                        target="_blank"
                        rel="noreferrer"
                        style={{ color: "var(--cyan)" }}
                      >
                        {sc.date} ({Math.round(sc.bytes / 1024)} KB)
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            </details>
          )}
        </aside>

        <main>
          {error && <div className="err">{error}</div>}

          {selectedProject && !activeAssessment && (() => {
            const rawName = user.email.split("@")[0];
            const displayName = rawName.charAt(0).toUpperCase() + rawName.slice(1);
            return (
              <div className="chat-shell">
                <div className="chat-thread">
                  <div className="chat-msg bot">
                    <strong>SPIDER</strong>
                    <div>
                      Hi <strong>{displayName}</strong>! 👋 Welcome to <strong>{selectedProject.name}</strong>.
                      What type of security scan would you like to run?
                    </div>
                    {chatStep === "mode" && (
                      <div className="chat-actions">
                        <button onClick={() => { setMode("dast"); setChatStep("target"); }}>
                          DAST (Live Website)
                        </button>
                        <button className="secondary" onClick={() => { setMode("sast"); setChatStep("lang"); }}>
                          SAST (Source Code .zip)
                        </button>
                        <button className="secondary" onClick={() => { setMode("combined"); setChatStep("target"); }}>
                          Combined (SAST + DAST)
                        </button>
                      </div>
                    )}
                  </div>

                  {chatStep !== "mode" && (
                    <div className="chat-msg user">
                      Mode: <strong>{mode.toUpperCase()}</strong>
                    </div>
                  )}

                  {(chatStep === "target" || (chatStep !== "mode" && (mode === "dast" || mode === "combined"))) && (
                    <div className="chat-msg bot">
                      Please enter the target URL you are authorized to test (for example: <code>http://127.0.0.1:3001</code>):
                    </div>
                  )}

                  {chatUrl && chatStep !== "target" && (
                    <div className="chat-msg user">Target: <code>{chatUrl}</code></div>
                  )}

                  {(chatStep === "subdomains" || (chatStep !== "mode" && chatStep !== "target" && (mode === "dast" || mode === "combined"))) && (
                    <div className="chat-msg bot">
                      Should the scope include all subdomains (<code>*.domain</code> wildcard)?
                      {chatStep === "subdomains" && (
                        <div className="chat-actions">
                          <button onClick={() => { setIncludeSubdomains(true); setChatStep("lang"); }}>
                            Yes — Include Subdomains (*.domain)
                          </button>
                          <button className="secondary" onClick={() => { setIncludeSubdomains(false); setChatStep("lang"); }}>
                            No — Exact Origin Only
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {chatStep !== "mode" && chatStep !== "target" && chatStep !== "subdomains" && (mode === "dast" || mode === "combined") && (
                    <div className="chat-msg user">
                      Subdomains: <strong>{includeSubdomains ? "Wildcard (*.domain) enabled" : "Exact origin only"}</strong>
                    </div>
                  )}

                  {(chatStep === "lang" || ["upload", "auth", "confirm"].includes(chatStep)) && (
                    <div className="chat-msg bot">
                      Which language / stack would you like to test? (<code>Node.js</code> / <code>PHP</code> / <code>Python</code>)
                      {chatStep === "lang" && (
                        <div className="chat-actions">
                          {(["nodejs", "php", "python", "auto"] as const).map((lg) => (
                            <button
                              key={lg}
                              className={lg === "auto" ? "secondary" : ""}
                              onClick={() => {
                                setChatLang(lg);
                                setChatStep(mode === "sast" || mode === "combined" ? "upload" : "auth");
                              }}
                            >
                              {lg === "nodejs" ? "Node.js" : lg === "php" ? "PHP" : lg === "python" ? "Python" : "Auto / All"}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {["upload", "auth", "confirm"].includes(chatStep) && (
                    <div className="chat-msg user">
                      Language / Stack: <strong>{chatLang === "nodejs" ? "Node.js" : chatLang === "php" ? "PHP" : chatLang === "python" ? "Python" : "Auto / All"}</strong>
                    </div>
                  )}

                  {(chatStep === "upload" || (["auth", "confirm"].includes(chatStep) && (mode === "sast" || mode === "combined"))) && (
                    <div className="chat-msg bot">
                      Please upload your source code archive (<code>.zip</code>) for static analysis:
                    </div>
                  )}

                  {zipFile && (mode === "sast" || mode === "combined") && chatStep !== "upload" && (
                    <div className="chat-msg user">Uploaded: <code>{zipFile.name}</code></div>
                  )}

                  {(chatStep === "auth" || chatStep === "confirm") && (mode === "dast" || mode === "combined") && (
                    <div className="chat-msg bot">
                      Does <code>{chatUrl}</code> require a login session (Cookie) or Username &amp; Password?
                    </div>
                  )}

                  {chatStep === "confirm" && (
                    <>
                      {(mode === "dast" || mode === "combined") && (
                        <div className="chat-msg user">
                          {chatAuthType === "none" && "No authentication needed (public scan)"}
                          {chatAuthType === "cookie" && "Session Cookie provided (encrypted)"}
                          {chatAuthType === "basic" && `Credentials provided for user: ${chatUser}`}
                        </div>
                      )}
                      <div className="chat-msg bot">
                        Ready to launch <strong>{mode.toUpperCase()}</strong> scan! You will get two live output files:
                        <br />1. <strong>Steps Log</strong> (every action &amp; check SPIDER runs)
                        <br />2. <strong>Findings, Payloads &amp; Remediation</strong> (vulnerabilities + how to fix them)
                        <div className="chat-actions">
                          <button disabled={chatBusy} onClick={startChatScan}>
                            {chatBusy ? "Starting Scan..." : "Confirm Authorization & Start Scan"}
                          </button>
                          <button className="secondary" onClick={resetChat}>Start Over</button>
                        </div>
                      </div>
                    </>
                  )}
                </div>

                {chatStep === "target" && (
                  <form
                    className="chat-input-box"
                    onSubmit={(e) => {
                      e.preventDefault();
                      try {
                        new URL(chatUrl.trim());
                        setError("");
                        setChatStep("subdomains");
                      } catch {
                        setError("Please enter a valid URL starting with http:// or https://");
                      }
                    }}
                  >
                    <label>Target URL</label>
                    <div style={{ display: "flex", gap: "0.5rem" }}>
                      <input
                        placeholder="http://127.0.0.1:3001"
                        value={chatUrl}
                        onChange={(e) => setChatUrl(e.target.value)}
                        required
                      />
                      <button type="submit">Send</button>
                    </div>
                  </form>
                )}

                {chatStep === "upload" && (
                  <div className="chat-input-box">
                    <label>Source Archive (.zip)</label>
                    <input
                      type="file"
                      accept=".zip"
                      onChange={(e) => {
                        const f = e.target.files?.[0] || null;
                        setZipFile(f);
                        if (f) setChatStep(mode === "combined" ? "auth" : "confirm");
                      }}
                    />
                  </div>
                )}

                {chatStep === "auth" && (
                  <div className="chat-input-box">
                    <div className="chat-actions">
                      <button
                        className={chatAuthType === "cookie" ? "" : "secondary"}
                        type="button"
                        onClick={() => setChatAuthType("cookie")}
                      >
                        Use Session Cookie
                      </button>
                      <button
                        className={chatAuthType === "basic" ? "" : "secondary"}
                        type="button"
                        onClick={() => setChatAuthType("basic")}
                      >
                        Use Username / Password
                      </button>
                      <button
                        className="secondary"
                        type="button"
                        onClick={() => {
                          setChatAuthType("none");
                          setChatStep("confirm");
                        }}
                      >
                        Skip (No Auth)
                      </button>
                    </div>

                    {chatAuthType === "cookie" && (
                      <div style={{ display: "flex", gap: "0.5rem" }}>
                        <input
                          type="password"
                          placeholder="PHPSESSID=...; security=low"
                          value={chatCookie}
                          onChange={(e) => setChatCookie(e.target.value)}
                        />
                        <button type="button" onClick={() => setChatStep("confirm")}>Continue</button>
                      </div>
                    )}

                    {chatAuthType === "basic" && (
                      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                        <input
                          placeholder="Username"
                          value={chatUser}
                          onChange={(e) => setChatUser(e.target.value)}
                        />
                        <input
                          type="password"
                          placeholder="Password"
                          value={chatPass}
                          onChange={(e) => setChatPass(e.target.value)}
                        />
                        <button type="button" onClick={() => setChatStep("confirm")}>Continue</button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })()}

          {selectedProject && false && (
            <>
              <div className="card">
                <h2>New Assessment in {selectedProject?.name}</h2>
                <form onSubmit={handleCreateAssessment}>
                  <label>Assessment Mode</label>
                  <select value={mode} onChange={(e) => setMode(e.target.value as any)}>
                    <option value="dast">DAST (Live Authorized Web Target)</option>
                    <option value="sast">SAST (Sandboxed Source ZIP)</option>
                    <option value="combined">Combined (SAST + DAST + Correlation)</option>
                  </select>

                  {(mode === "dast" || mode === "combined") && (
                    <>
                      <label>Authorized Target Origins (comma-separated)</label>
                      <input value={originsText} onChange={(e) => setOriginsText(e.target.value)} />
                      <label>
                        <input
                          type="checkbox"
                          checked={includeSubdomains}
                          onChange={(e) => setIncludeSubdomains(e.target.checked)}
                        />
                        Include subdomains (*.root) — wildcard scope recorded in snapshot
                      </label>
                      <br />
                      <p>Scope uses the exact scheme, host and port entered above. Discovered external links do not expand authorization. Paths below are excluded.</p>
                      <label>Explicit Local Lab Hosts (optional, comma-separated)</label>
                      <input value={labHostsText} onChange={(e) => setLabHostsText(e.target.value)} placeholder="127.0.0.1" />
                      <small>For Juice Shop or local fixtures, enter 127.0.0.1 here to explicitly authorize that lab host. The target origin and port still restrict the scan.</small>
                      <label>Excluded Destructive Paths (always enforced)</label>
                      <input value={excludedPaths} onChange={(e) => setExcludedPaths(e.target.value)} />
                      <div style={{ marginBottom: "0.75rem" }}>
                        <strong>Permitted Capabilities:</strong>{" "}
                        {(
                          ["web_testing", "network_discovery", "sqli_proof", "callback_testing", "record_creation", "account_creation"] as const
                        ).map((c) => (
                          <label key={c} style={{ marginRight: "1rem" }}>
                            <input type="checkbox" checked={caps.includes(c)} onChange={() => toggleCap(c)} />
                            {c}
                          </label>
                        ))}
                      </div>

                      <div className="card">
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <strong>Temporary Scan Identities (Encrypted, Wiped on Completion)</strong>
                          <button type="button" className="secondary" onClick={addDraftIdentity}>
                            + Add Identity
                          </button>
                        </div>
                        {identities.map((idn, idx) => (
                          <div key={idx} style={{ borderTop: "1px solid var(--border)", marginTop: "0.6rem", paddingTop: "0.6rem" }}>
                            <label>Label &amp; Role</label>
                            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.5rem" }}>
                              <input value={idn.label} onChange={(e) => updateIdentity(idx, { label: e.target.value })} placeholder="alice" />
                              <input value={idn.role} onChange={(e) => updateIdentity(idx, { role: e.target.value })} placeholder="user / admin" />
                            </div>
                            <label>Exact Origin &amp; Auth Kind</label>
                            <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: "0.5rem" }}>
                              <input value={idn.origin} onChange={(e) => updateIdentity(idx, { origin: e.target.value })} />
                              <select value={idn.auth_kind} onChange={(e) => updateIdentity(idx, { auth_kind: e.target.value as any })}>
                                <option value="bearer">Bearer Token</option>
                                <option value="cookie">Session Cookie</option>
                              </select>
                            </div>
                            <label>Secret Value (never echoed back after submission)</label>
                            <input
                              type="password"
                              value={idn.secretValue}
                              onChange={(e) => updateIdentity(idx, { secretValue: e.target.value })}
                            />
                            <label>Declared Owned Resource Paths (comma-separated, for IDOR checks)</label>
                            <input
                              placeholder="/api/orders/101, /api/profile/alice"
                              value={idn.ownedPaths}
                              onChange={(e) => updateIdentity(idx, { ownedPaths: e.target.value })}
                            />
                            <button type="button" className="danger" onClick={() => removeIdentity(idx)}>
                              Remove Identity
                            </button>
                          </div>
                        ))}
                      </div>

                      <label>Optional User Hypotheses (one per line, recorded for manual/design review)</label>
                      <textarea
                        rows={2}
                        placeholder="Verify coupon redemption race condition on /api/checkout"
                        value={hypothesesText}
                        onChange={(e) => setHypothesesText(e.target.value)}
                      />
                    </>
                  )}

                  {(mode === "sast" || mode === "combined") && (
                    <>
                      <label>Source Code Archive (.zip only — no nested archives/symlinks)</label>
                      <input type="file" accept=".zip" onChange={(e) => setZipFile(e.target.files?.[0] || null)} />
                    </>
                  )}

                  <label style={{ display: "block", margin: "0.5rem 0" }}>
                    <input type="checkbox" checked={toolsOnly} onChange={(e) => setToolsOnly(e.target.checked)} />
                    Tools-Only Baseline Mode (disable local Ollama calls for benchmark comparison)
                  </label>

                  <label style={{ display: "block", margin: "0.75rem 0" }}>
                    <input
                      type="checkbox"
                      checked={authorized}
                      onChange={(e) => setAuthorized(e.target.checked)}
                      required
                    />
                    I attest that I have explicit authorization to test the specified target and source.
                  </label>
                  <button type="submit">Create Draft Assessment</button>
                </form>
              </div>

              <div className="card">
                <h2>Assessment History ({assessments.length})</h2>
                {assessments.map((a) => (
                  <div key={a.id} style={{ padding: "0.5rem 0", borderBottom: "1px solid var(--border)" }}>
                    <code>{a.id.slice(0, 8)}</code> &middot; <strong>{a.mode.toUpperCase()}</strong> &middot; status:{" "}
                    <span className="badge">{a.status}</span> &middot;{" "}
                    <button className="secondary" onClick={() => openAssessment(a.id)}>Open Console</button>
                  </div>
                ))}
              </div>
            </>
          )}

          {activeAssessment && (
            <div>
              <div className="card">
                <button className="secondary" onClick={() => setActiveAssessment(null)}>&larr; Back to Project</button>
                <h2>
                  Assessment <code>{activeAssessment.id.slice(0, 8)}</code>
                  <span className="badge">{activeAssessment.mode.toUpperCase()}</span>
                  <span className="badge">{activeAssessment.status}</span>
                </h2>
                {activeAssessment.interruption_reason && (
                  <p style={{ color: "var(--warn)" }}>Interrupted reason: {activeAssessment.interruption_reason}</p>
                )}

                {pendingInputs.map((req: any) => (
                  <div key={req.id} className="card" style={{ borderColor: "var(--warn)" }}>
                    <h3>Action Required ({req.kind})</h3>
                    <p>{req.prompt}</p>
                    {req.kind === "manual_auth" && (
                      <input
                        type="password"
                        placeholder="Paste authenticated Cookie header value if completing manual OAuth/MFA"
                        value={manualCookie}
                        onChange={(e) => setManualCookie(e.target.value)}
                      />
                    )}
                    <button onClick={() => handleRespondInput(req.id, req.kind === "approval" ? "approve" : "answer")}>
                      {req.kind === "approval" ? "Approve Step" : "Submit Session"}
                    </button>
                    <button className="secondary" onClick={() => handleRespondInput(req.id, "skip")}>
                      Skip &amp; Continue Public Checks
                    </button>
                  </div>
                ))}

                <div>
                  {activeAssessment.status === "draft" && (
                    <button onClick={() => sendLifecycleCommand("start")}>Start Assessment</button>
                  )}
                  {activeAssessment.status === "running" && (
                    <button className="secondary" onClick={() => sendLifecycleCommand("pause")}>Pause</button>
                  )}
                  {(activeAssessment.status === "paused" || activeAssessment.status === "interrupted") && (
                    <button onClick={() => sendLifecycleCommand("resume")}>Resume</button>
                  )}
                  {!["completed", "failed", "cancelled"].includes(activeAssessment.status) && (
                    <button className="danger" onClick={() => sendLifecycleCommand("cancel")}>Cancel Scan</button>
                  )}
                  <button className="secondary" onClick={handleRerun}>Clone &amp; Rerun</button>
                  <a href={`/api/v1/assessments/${activeAssessment.id}/reports/html`} target="_blank" rel="noreferrer">
                    <button className="secondary" type="button">Export HTML Report</button>
                  </a>
                  <a href={`/api/v1/assessments/${activeAssessment.id}/reports/pdf`} target="_blank" rel="noreferrer">
                    <button className="secondary" type="button">Export PDF Report</button>
                  </a>
                </div>
              </div>

              <div className="tabs">
                <button
                  className={resultFile === "steps" ? "" : "secondary"}
                  onClick={() => setResultFile("steps")}
                >
                  File 1: Steps Log ({events.length})
                </button>
                <button
                  className={resultFile === "findings" ? "" : "secondary"}
                  onClick={() => setResultFile("findings")}
                >
                  File 2: Findings, Payloads &amp; Solutions ({findings.length})
                </button>
                <button
                  className="secondary"
                  onClick={() => downloadFile(`spider-steps-${activeAssessment.id.slice(0, 8)}.txt`, buildStepsText())}
                >
                  Download Steps (.txt)
                </button>
                <button
                  className="secondary"
                  onClick={() => downloadFile(`spider-findings-${activeAssessment.id.slice(0, 8)}.md`, buildFindingsMarkdown(), "text/markdown;charset=utf-8")}
                >
                  Download Findings (.md)
                </button>
              </div>

              {resultFile === "steps" && (
                <div className="card">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <h3 style={{ margin: 0 }}>File 1: Execution Steps &amp; Coverage</h3>
                    <button
                      className="secondary"
                      onClick={() => downloadFile(`spider-steps-${activeAssessment.id.slice(0, 8)}.txt`, buildStepsText())}
                    >
                      Download steps.txt
                    </button>
                  </div>
                  <div style={{ marginTop: "0.75rem" }}>
                    {events.map((ev) => (
                      <div key={ev.seq} className="step-row">
                        <code>#{ev.seq}</code>
                        <div>
                          <strong>{ev.type}</strong>
                          {ev.data && Object.keys(ev.data).length > 0 && (
                            <div style={{ color: "var(--muted)", fontSize: "0.84rem" }}>
                              {JSON.stringify(ev.data)}
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {false && selectedProject && (() => {
                const stages = ["recon", "testing", "analysis", "remediation", "reporting"];
                const reached = new Set(
                  events
                    .filter((e) => e.type === "supervisor_step" && e.data?.next_node)
                    .map((e) => e.data.next_node)
                );
                const isDone = activeAssessment.status === "completed";
                return (
                  <div className="card">
                    <h3>Assessment Progress</h3>
                    <p>
                      Status: <span className="badge">{activeAssessment.status}</span> &middot;{" "}
                      Findings discovered: <strong>{findings.length}</strong> &middot;{" "}
                      Checks completed: <strong>{coverage.length}</strong>
                    </p>
                    <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap", margin: "0.75rem 0" }}>
                      {stages.map((st) => {
                        const active = reached.has(st);
                        return (
                          <span
                            key={st}
                            className={`badge ${isDone || active ? "Confirmed" : ""}`}
                            style={{
                              borderColor: isDone || active ? "var(--accent)" : "var(--border)",
                              color: isDone || active ? "var(--accent)" : "var(--muted)",
                            }}
                          >
                            {st.toUpperCase()}: {isDone ? "done" : active ? "active" : "pending"}
                          </span>
                        );
                      })}
                    </div>
                    <details style={{ marginTop: "0.75rem" }}>
                      <summary style={{ cursor: "pointer", color: "var(--muted)" }}>
                        Advanced: Raw agent &amp; tool telemetry ({events.length} events)
                      </summary>
                      <label style={{ display: "block", marginTop: "0.5rem" }}>
                        <input type="checkbox" checked={showRawLogs} onChange={(e) => setShowRawLogs(e.target.checked)} />
                        Show sanitized event payloads
                      </label>
                      <ul>
                        {events.map((ev) => (
                          <li key={ev.seq}>
                            <code>#{ev.seq}</code> <strong>{ev.type}</strong>
                            {showRawLogs && <pre>{JSON.stringify(ev.data, null, 2)}</pre>}
                          </li>
                        ))}
                      </ul>
                    </details>
                  </div>
                );
              })()}

              {detailTab === "plan" && (
                <div className="card">
                  <h3>Versioned Testing Plans</h3>
                  {plans.length === 0 ? (
                    <p>Plan is generated automatically when the worker starts the assessment.</p>
                  ) : (
                    plans.map((p) => (
                      <div key={p.seq}>
                        <h4>Version {p.seq}</h4>
                        <pre>{p.markdown}</pre>
                      </div>
                    ))
                  )}
                </div>
              )}

              {detailTab === "hypotheses" && (
                <div className="card">
                  <h3>Agent-Tracked Hypotheses &amp; Bounded Revisits</h3>
                  {hypotheses.length === 0 ? (
                    <p>No dynamic capability hypotheses recorded for this assessment.</p>
                  ) : (
                    <ul>
                      {hypotheses.map((hp) => (
                        <li key={hp.id}>
                          <strong>{hp.capability}</strong> on <code>{hp.target}</code> &middot; status:{" "}
                          <span className="badge">{hp.status}</span> (revisits: {hp.revisit_count}) — {hp.rationale}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}

              {resultFile === "findings" && (
                <div>
                  <p>Review verified issues first. Expand each location to inspect the captured test and evidence.</p>
                  {!findings.length && <div className="card">No findings recorded yet. Check scan progress and coverage.</div>}
                  {findings.map((f) => {
                    const visible = f.instances.filter((i: any) => i.status !== "False Positive");
                    const unique = Array.from(new Map(visible.map((i: any) => [JSON.stringify([i.location.url, i.location.file, i.location.param, i.detail, i.status]), i])).values()) as any[];
                    if (!unique.length) return null;
                    const summary: Record<string, string> = {
                      sql_injection: "Input may change a database query. Confirmed results require controlled proof of query behavior.",
                      xss: "Input may be interpreted as browser code. Reflection alone does not confirm execution.",
                      security_headers: "Some browser security protections are missing or need review.",
                      verbose_errors: "Error responses expose internal application or database details.",
                      transport_security: "The connection does not provide the expected transport protection.",
                      cookie_flags: "Session cookies are missing protective attributes.",
                      access_control: "A user may access a resource belonging to another identity."
                    };
                    return <article key={f.id} className="card finding-card">
                      <div className="finding-heading"><h3>{f.title}</h3><span className={`badge ${f.status.split(" ")[0]}`}>{f.status === "Inconclusive" ? "Needs verification" : f.status}</span></div>
                      <p>{f.description || summary[f.type] || "A security issue was observed. Review the location and captured verification below."}</p>
                      <p className="finding-meta">{unique.length} affected location{unique.length !== 1 ? "s" : ""} · {f.source.toUpperCase()}</p>
                      {unique.map((i: any, idx: number) => {
                        const rawTarget = i.location.url || `${i.location.file}:${i.location.line}`;
                        let cleanPath = rawTarget;
                        try {
                          if (rawTarget.startsWith("http")) {
                            const u = new URL(rawTarget);
                            cleanPath = `${u.pathname}${u.search}` || "/";
                          }
                        } catch {
                          cleanPath = rawTarget;
                        }
                        return (
                          <details key={i.id} className="finding-location" open={idx < 3}>
                            <summary>
                              <span className="badge">{i.status === "Inconclusive" ? "Needs verification" : i.status}</span>{" "}
                              <strong>Path:</strong> <code>{i.location.method || "GET"} {cleanPath}</code>
                              {i.location.param && <span> &middot; <strong>Param:</strong> <code>{i.location.param}</code></span>}
                            </summary>
                            <p><strong>What was found:</strong> {i.detail}</p>
                            {i.location.probe ? (
                              <div className="finding-proof">
                                <strong>{i.status === "Confirmed" ? "Exploit / Verification Payload" : "Test Probe (Unconfirmed)"}</strong>
                                <pre>{i.location.probe.payload}</pre>
                                {i.location.probe.control_payload && (
                                  <>
                                    <small>Control payload</small>
                                    <pre>{i.location.probe.control_payload}</pre>
                                  </>
                                )}
                                <p><strong>Observed behavior:</strong> {i.location.probe.observed}</p>
                              </div>
                            ) : (
                              <p className="finding-meta">
                                <strong>Verification method:</strong>{" "}
                                {["security_headers", "transport_security", "cookie_flags", "vulnerable_components", "nuclei_findings"].includes(f.type)
                                  ? `Direct HTTP/TLS inspection on ${cleanPath} (${i.detail}).`
                                  : "Payload was not recorded for this legacy run; start a new scan to capture exact payloads."}
                              </p>
                            )}
                            <details>
                              <summary>Technical evidence</summary>
                              {i.evidence_ids.map((eid: string) => (
                                <button key={eid} className="secondary" onClick={() => handleViewEvidence(eid)}>
                                  View captured evidence
                                </button>
                              ))}
                            </details>
                          </details>
                        );
                      })}
                      {f.remediation && <div className="finding-remediation"><strong>How to fix</strong><p>{f.remediation.summary}</p></div>}
                      <details className="finding-technical"><summary>Scoring and limitations</summary><p>CVSS {f.cvss.version}: {f.cvss.score} · {f.cwe} · {f.owasp}</p><p>{f.limitations}</p><code>{f.cvss.vector}</code></details>
                    </article>;
                  })}
                </div>
              )}

              {detailTab === "coverage" && (
                <div className="card">
                  <h3>Explicit Capability Coverage Matrix</h3>
                  <p><code>no_indicator</code> means executed without findings — not a guarantee of zero vulnerabilities.</p>
                  <ul>
                    {coverage.map((c, idx) => (
                      <li key={idx}>
                        <strong>{c.capability}</strong>: <code>{c.outcome}</code> {c.reason && `— ${c.reason}`}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {detailTab === "compare" && (
                <div className="card">
                  <h3>Compare Against Baseline Assessment</h3>
                  <form onSubmit={handleRunComparison}>
                    <label>Baseline Assessment</label>
                    <select value={compareBaseline} onChange={(e) => setCompareBaseline(e.target.value)} required>
                      <option value="">-- select baseline --</option>
                      {assessments
                        .filter((x) => x.id !== activeAssessment.id)
                        .map((x) => (
                          <option key={x.id} value={x.id}>
                            {x.id.slice(0, 8)} ({x.mode} - {x.status})
                          </option>
                        ))}
                    </select>
                    <button type="submit">Compute Coverage-Aware Diff</button>
                  </form>
                  {compareResult && <pre>{JSON.stringify(compareResult, null, 2)}</pre>}
                </div>
              )}

              {evidenceModal && (
                <div className="card">
                  <h3>Sanitized Artifact {evidenceModal.id}</h3>
                  <button className="secondary" onClick={() => setEvidenceModal(null)}>Close Viewer</button>
                  <pre>{evidenceModal.text}</pre>
                </div>
              )}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
