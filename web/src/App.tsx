import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Languages,
  LogOut,
  Moon,
  Pause,
  Play,
  Plus,
  Save,
  Server,
  Shield,
  Sun,
  Trash2,
  Zap,
} from "lucide-react";
import logoUrl from "./assets/logo.svg";
import { Lang, makeT, toFaDigits } from "./i18n";
import { BarChart, ChartPoint } from "./Chart";

type Tab = "nodes" | "transports" | "traffic";

type MethodResult = {
  method_id: number;
  success: boolean;
  latency_ms: number;
  error_reason?: string;
  tested_at?: string;
};

type TunnelConfig = {
  id: number;
  name: string;
  security: number;
  traffic_type: string;
  implemented: boolean;
  experimental: boolean;
  enabled: boolean;
  listen_port: number;
  forward_ports: string;
  sni?: string;
  ws_path?: string;
  reality_dest?: string;
  reality_sni?: string;
  speed_limit_mbps: string;
  last_discovery?: MethodResult;
  [k: string]: unknown;
};

type NodePeer = {
  id: string;
  name: string;
  ip: string;
  status: string;
  running: boolean;
  sync_state: string;
  config_version: number;
  next_retry_at?: string;
  tunnels: TunnelConfig[];
};

type SystemStats = {
  cpu_pct: number;
  cores: number;
  mem_total: number;
  mem_used: number;
  load1: number;
  uptime_sec: number;
  app_cpu_pct: number;
  app_rss: number;
  app_uptime_sec: number;
  active_conns: number;
};

type PeerTraffic = {
  up: number;
  down: number;
  today_up: number;
  today_down: number;
  month_up: number;
  month_down: number;
  up_bps: number;
  down_bps: number;
  conns: number;
  ports?: { port: number; up: number; down: number }[] | null;
  days?: { date: string; up: number; down: number }[] | null;
};

type MethodHealth = {
  id: number;
  name: string;
  enabled: boolean;
  warm: boolean;
  known: boolean;
  healthy: boolean;
  latency_ms: number;
  last_ok_sec: number;
  conns: number;
  port?: number;
  remote_busy_port?: number;
};

type PortMode = { mode: "auto" | "pin" | "pin_fallback"; method?: number; current?: number };

type NodeView = {
  id: string;
  ports: number[] | null;
  port_status: Record<string, string> | null;
  traffic: PeerTraffic;
  join_command?: string;
  methods: MethodHealth[] | null;
  port_modes: Record<string, PortMode> | null;
  warm_count: number;
};

type DailyUsage = { date: string; rx_bytes: number; tx_bytes: number };

const METHOD_NOTES: Record<number, string> = {
  10: "No TLS or SNI on the wire, no fixed bytes; first choice",
  24: "Raw TCP/UDP packets; for networks where normal connections struggle",
  1: "WebSocket over TLS; works through a CDN",
  8: "UDP-based, fast, carries UDP",
  28: "Scanners only see the real target site",
};

const SHORT: Record<number, string> = { 1: "WSS", 8: "QUIC", 10: "Noise", 24: "RAW", 28: "REALITY" };

function fmtBytes(n: number): string {
  if (!n || n < 0) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}`;
}

function fmtUptime(sec: number): string {
  if (!sec) return "-";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : `${m}m`;
}

// nodeDays returns the last `n` days of a node's traffic for the chart,
// zero-filled so a new node still shows an empty axis.
function nodeDays(tr: PeerTraffic | undefined, n: number): ChartPoint[] {
  const src = tr?.days || [];
  const out: ChartPoint[] = [];
  const now = new Date();
  for (let i = n - 1; i >= 0; i--) {
    const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i);
    const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
    const hit = src.find((x) => x.date === key);
    out.push({ date: key, a: hit?.up || 0, b: hit?.down || 0 });
  }
  if (src.length >= n) {
    return src.slice(-n).map((x) => ({ date: x.date, a: x.up, b: x.down }));
  }
  return out;
}

async function postJSON(url: string, body: unknown): Promise<Response> {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export default function App() {
  const [lang, setLang] = useState<Lang>(() =>
    localStorage.getItem("stmini_lang") === "fa" ? "fa" : "en"
  );
  const t = useMemo(() => makeT(lang), [lang]);
  const num = (s: string | number) => (lang === "fa" ? toFaDigits(String(s)) : String(s));

  const [dark, setDark] = useState(() => localStorage.getItem("stmini_theme") !== "light");
  const [tab, setTab] = useState<Tab>(() => {
    const v = localStorage.getItem("stmini_tab");
    return v === "transports" || v === "traffic" ? v : "nodes";
  });

  const [version, setVersion] = useState("");
  const [serverTime, setServerTime] = useState("");
  const [nodes, setNodes] = useState<NodePeer[]>([]);
  const [views, setViews] = useState<Record<string, NodeView>>({});
  const [sys, setSys] = useState<SystemStats | null>(null);
  const [days, setDays] = useState<DailyUsage[]>([]);
  const [range, setRange] = useState<7 | 30>(7);
  const [nodeRange, setNodeRange] = useState<Record<string, 7 | 30>>({});

  const [newName, setNewName] = useState("");
  const [newIP, setNewIP] = useState("");
  const [newPorts, setNewPorts] = useState("");
  const [formError, setFormError] = useState("");
  const [adding, setAdding] = useState(false);

  const [copied, setCopied] = useState<string | null>(null);
  const [portDraft, setPortDraft] = useState<Record<string, string>>({});
  const [portMsg, setPortMsg] = useState<Record<string, { ok: boolean; text: string }>>({});
  const [busy, setBusy] = useState<string | null>(null);

  const [selNode, setSelNode] = useState(() => localStorage.getItem("stmini_node") || "");
  const [openMethod, setOpenMethod] = useState<number | null>(null);
  const [drafts, setDrafts] = useState<Record<string, TunnelConfig>>({});
  const [tunnelMsg, setTunnelMsg] = useState<Record<string, { ok: boolean; text: string }>>({});

  // ---- language / theme ----------------------------------------------------
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    localStorage.setItem("stmini_lang", lang);
  }, [lang]);

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    localStorage.setItem("stmini_theme", dark ? "dark" : "light");
  }, [dark]);

  function chooseLang(l: Lang) {
    setLang(l);
    void postJSON("/api/v1/settings/lang", { lang: l });
  }

  // ---- data ----------------------------------------------------------------
  async function loadState() {
    try {
      const res = await fetch("/api/v1/state");
      if (res.status === 401) {
        window.location.href = "/login";
        return;
      }
      if (!res.ok) return;
      const d = await res.json();
      setVersion(d.app_version || "");
      setServerTime(d.server_time || "");
      const list: NodePeer[] = Array.isArray(d.servers) ? d.servers : [];
      setNodes(list);
      setSelNode((prev) => (list.some((n) => n.id === prev) ? prev : list[0]?.id || ""));
    } catch {
      /* transient */
    }
  }

  async function loadStats(first = false) {
    try {
      const res = await fetch("/api/v1/stats");
      if (!res.ok) return;
      const d = await res.json();
      if (d.system) setSys(d.system);
      const m: Record<string, NodeView> = {};
      for (const n of (d.nodes || []) as NodeView[]) m[n.id] = n;
      setViews(m);
      if (first && (d.lang === "fa" || d.lang === "en")) setLang(d.lang);
    } catch {
      /* transient */
    }
  }

  async function loadDays() {
    try {
      const res = await fetch("/api/v1/analytics");
      if (!res.ok) return;
      const d = await res.json();
      if (Array.isArray(d.days)) setDays(d.days);
    } catch {
      /* transient */
    }
  }

  useEffect(() => {
    void loadState();
    void loadStats(true);
    void loadDays();
    const a = setInterval(() => {
      void loadState();
      void loadStats();
    }, 3000);
    const b = setInterval(() => void loadDays(), 60000);
    return () => {
      clearInterval(a);
      clearInterval(b);
    };
  }, []);

  function switchTab(x: Tab) {
    setTab(x);
    localStorage.setItem("stmini_tab", x);
  }

  // ---- node actions ----------------------------------------------------------
  async function addNode(e: React.FormEvent) {
    e.preventDefault();
    setFormError("");
    if (!newName.trim() || !newIP.trim() || !newPorts.trim()) {
      setFormError(t("Name, IP and at least one port are required."));
      return;
    }
    setAdding(true);
    try {
      const res = await postJSON("/api/v1/servers", {
        name: newName.trim(),
        ip: newIP.trim(),
        ports: newPorts.trim(),
      });
      if (!res.ok) {
        setFormError(await res.text());
        return;
      }
      setNewName("");
      setNewIP("");
      setNewPorts("");
      await loadState();
      await loadStats();
    } finally {
      setAdding(false);
    }
  }

  async function nodeAction(id: string, action: "play" | "pause" | "delete") {
    if (action === "delete" && !window.confirm(t("Delete this node? Its ports are released and the remote side stops working."))) return;
    await postJSON("/api/v1/servers/action", { server_id: id, action });
    await loadState();
    await loadStats();
  }

  async function copyText(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    setCopied(key);
    setTimeout(() => setCopied(null), 2500);
  }

  async function savePorts(id: string) {
    const raw = portDraft[id];
    if (raw === undefined) return;
    setBusy("ports:" + id);
    try {
      const res = await postJSON("/api/v1/servers/ports", { server_id: id, ports: raw });
      const text = res.ok ? t("Ports saved. The remote node updates on its own.") : await res.text();
      setPortMsg((p) => ({ ...p, [id]: { ok: res.ok, text } }));
      if (res.ok) {
        setPortDraft((p) => {
          const n = { ...p };
          delete n[id];
          return n;
        });
      }
      await loadState();
      await loadStats();
    } finally {
      setBusy(null);
    }
  }

  async function setPortMode(id: string, port: number, value: string) {
    let mode = "auto";
    let method = 0;
    if (value !== "auto") {
      const [m, idStr] = value.split(":");
      mode = m;
      method = Number(idStr);
    }
    await postJSON("/api/v1/servers/portmode", { server_id: id, port, mode, method });
    await loadStats();
  }

  async function setWarm(id: string, n: number) {
    await postJSON("/api/v1/servers/warm", { server_id: id, warm_count: n });
    await loadStats();
  }

  // ---- transport actions ---------------------------------------------------------
  const node = nodes.find((n) => n.id === selNode);

  function draftOf(n: NodePeer, tc: TunnelConfig): TunnelConfig {
    return drafts[`${n.id}:${tc.id}`] || tc;
  }

  function editDraft(n: NodePeer, tc: TunnelConfig, patch: Partial<TunnelConfig>) {
    const k = `${n.id}:${tc.id}`;
    setDrafts((p) => ({ ...p, [k]: { ...(p[k] || tc), ...patch } }));
  }

  async function saveTunnel(n: NodePeer, tc: TunnelConfig, override?: Partial<TunnelConfig>) {
    const k = `${n.id}:${tc.id}`;
    const body = { ...draftOf(n, tc), ...(override || {}) };
    if (!body.speed_limit_mbps || String(body.speed_limit_mbps).trim() === "") body.speed_limit_mbps = "0";
    setBusy("tun:" + k);
    try {
      const res = await postJSON("/api/v1/tunnels", { server_id: n.id, tunnel: body });
      const text = res.ok ? t("Saved. The remote node receives it automatically.") : await res.text();
      setTunnelMsg((p) => ({ ...p, [k]: { ok: res.ok, text } }));
      if (res.ok) {
        setDrafts((p) => {
          const x = { ...p };
          delete x[k];
          return x;
        });
        setTimeout(() => setTunnelMsg((p) => {
          const x = { ...p };
          delete x[k];
          return x;
        }), 3500);
      }
      await loadState();
    } finally {
      setBusy(null);
    }
  }

  async function pingTunnel(n: NodePeer, tc: TunnelConfig) {
    const k = `${n.id}:${tc.id}`;
    setBusy("ping:" + k);
    try {
      await postJSON("/api/v1/tunnels/ping", { server_id: n.id, method_id: tc.id });
      await loadState();
      await loadStats();
    } finally {
      setBusy(null);
    }
  }

  async function logout() {
    await fetch("/logout", { method: "POST" });
    window.location.href = "/login";
  }

  // ---- render helpers -----------------------------------------------------------
  const statusText = (n: NodePeer) => (!n.running ? t("PAUSED") : t(n.status || "WAITING"));
  const statusClass = (n: NodePeer) =>
    !n.running ? "" : n.status === "CONNECTED" ? "online" : n.status === "TESTING" ? "testing" : "";

  function carrierBadge(m: MethodHealth) {
    let cls = "stm-carrier";
    let detail = t("not checked");
    if (!m.enabled) {
      cls += " off";
      detail = t("disabled");
    } else if (m.remote_busy_port) {
      cls += " bad";
      detail = t("port busy on node");
    } else if (m.known && m.healthy) {
      cls += " ok";
      detail = `${num(m.latency_ms)}ms`;
    } else if (m.known) {
      cls += " bad";
      detail = t("down");
    }
    if (m.warm && m.enabled) cls += " warm";
    return (
      <span
        className={cls}
        key={m.id}
        title={`${m.name}${m.port ? " • :" + m.port : ""}${m.warm ? " • " + t("Warm") : ""}${
          m.remote_busy_port ? " • " + t("Another program uses this port on the remote server. Change it in the Transports tab.") : ""
        }`}
      >
        {m.warm && m.enabled && <Zap size={11} />}
        <b>{SHORT[m.id] || m.name}</b>
        <span>{detail}</span>
        {m.conns > 0 && <span className="stm-carrier-conns">{num(m.conns)}</span>}
      </span>
    );
  }

  function renderNode(n: NodePeer) {
    const v = views[n.id];
    const tr = v?.traffic;
    const ports = v?.ports || [];
    const pstatus = v?.port_status || {};
    const modes = v?.port_modes || {};
    const methods = v?.methods || [];
    const draft = portDraft[n.id];
    const msg = portMsg[n.id];
    const isCopied = copied === n.id;

    return (
      <article className="server-card-block" key={n.id}>
        <div className="server-row">
          <div className="server-main-col">
            <div className="server-symbol">
              <Server size={18} />
            </div>
            <div className="server-info">
              <div className="server-title-row">
                <span className="server-name">{n.name}</span>
              </div>
              <div className="server-address">
                <span className="ip-text" dir="ltr">{n.ip}</span>
                <span className="stm-sync">
                  {" • "}
                  {n.sync_state === "synced" ? t("Synced") : t("Waiting for remote sync")} (v{num(n.config_version)})
                </span>
              </div>
            </div>
          </div>
          <div className="server-controls-col">
            <div className="server-state">
              <span className={`state-dot ${statusClass(n)}`} />
              <span>{statusText(n)}</span>
            </div>
            <div className="server-buttons-group">
              <button
                className="next-method-btn"
                onClick={() => v?.join_command && copyText(n.id, v.join_command)}
                title={t("Run this one line as root on the remote server.")}
                style={isCopied ? { borderColor: "var(--green)", color: "var(--green)" } : undefined}
              >
                {isCopied ? <Check size={14} /> : <Copy size={14} />}
                <span>{isCopied ? t("Copied") : t("Copy Install Command")}</span>
              </button>
              <button
                className={`server-action ${n.running ? "pause" : "play"}`}
                onClick={() => nodeAction(n.id, n.running ? "pause" : "play")}
                title={n.running ? t("Pause") : t("Resume")}
                aria-label={n.running ? t("Pause") : t("Resume")}
              >
                {n.running ? <Pause size={16} /> : <Play size={16} />}
              </button>
              <button
                className="icon-button delete-button"
                onClick={() => nodeAction(n.id, "delete")}
                title={t("Delete")}
                aria-label={t("Delete")}
              >
                <Trash2 size={16} />
              </button>
            </div>
          </div>
        </div>

        <div className="stm-node">
          <section className="stm-sec">
            <div className="stm-sec-head">
              <span className="stm-sec-title">{t("USAGE")}</span>
              <div className="range-selector stm-range-sm">
                {([7, 30] as const).map((r) => (
                  <button key={r} className={`range-btn ${(nodeRange[n.id] || 7) === r ? "active" : ""}`} onClick={() => setNodeRange((p) => ({ ...p, [n.id]: r }))}>
                    {t(r === 7 ? "7 days" : "30 days")}
                  </button>
                ))}
              </div>
            </div>
            <div className="stm-stats">
              <div className="stm-stat stm-stat-live">
                <span className="stm-stat-label">{t("Live speed")}</span>
                <span className="stm-stat-up" dir="ltr"><ArrowUp size={12} />{num(fmtBytes(tr?.up_bps || 0))}/s</span>
                <span className="stm-stat-down" dir="ltr"><ArrowDown size={12} />{num(fmtBytes(tr?.down_bps || 0))}/s</span>
              </div>
              {(
                [
                  ["Today", tr?.today_up, tr?.today_down],
                  ["This month", tr?.month_up, tr?.month_down],
                  ["Total", tr?.up, tr?.down],
                ] as [string, number | undefined, number | undefined][]
              ).map(([label, u, d]) => (
                <div className="stm-stat" key={label}>
                  <span className="stm-stat-label">{t(label)}</span>
                  <span className="stm-stat-sum" dir="ltr">{num(fmtBytes((u || 0) + (d || 0)))}</span>
                  <span className="stm-stat-split" dir="ltr">
                    ↑{num(fmtBytes(u || 0))} ↓{num(fmtBytes(d || 0))}
                  </span>
                </div>
              ))}
              <div className="stm-stat">
                <span className="stm-stat-label">{t("Connections")}</span>
                <span className="stm-stat-sum">{num(tr?.conns || 0)}</span>
                <span className="stm-stat-split">{t("open now")}</span>
              </div>
            </div>
            <BarChart
              data={nodeDays(tr, nodeRange[n.id] || 7)}
              labelA={t("Upload")}
              labelB={t("Download")}
              fmt={fmtBytes}
              num={num}
              height={150}
            />
          </section>

          <section className="stm-sec">
            <div className="stm-sec-head">
              <span className="stm-sec-title">{t("CARRIERS")}</span>
              <label className="stm-warm" title={t("Kept connected and checked every few minutes. 1 = one method at a time.")}>
                <Zap size={12} />
                <span>{t("warm methods")}</span>
                <select value={v?.warm_count || 2} onChange={(e) => setWarm(n.id, Number(e.target.value))}>
                  {[1, 2, 3, 4, 5].map((x) => (
                    <option key={x} value={x}>
                      {num(x)}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <div className="stm-carriers">{methods.map(carrierBadge)}</div>
          </section>

          <section className="stm-sec">
            <div className="stm-sec-head">
              <span className="stm-sec-title">{t("PORTS")}</span>
              <span className="item-count">{num(ports.length)}</span>
            </div>
            {ports.length === 0 ? (
              <span className="stm-port-empty">{t("No ports yet")}</span>
            ) : (
              <div className="stm-ptable">
                <div className="stm-ptable-head">
                  <span>{t("Port")}</span>
                  <span>{t("Method")}</span>
                  <span>{t("Now on")}</span>
                  <span>{t("Used")}</span>
                </div>
                {ports.map((p) => {
                  const st = pstatus[String(p)];
                  const pm = modes[String(p)] || { mode: "auto" };
                  const pt = tr?.ports?.find((x) => x.port === p);
                  const val = pm.mode === "auto" ? "auto" : `${pm.mode}:${pm.method}`;
                  return (
                    <div className={`stm-ptable-row ${st === "busy" ? "busy" : st === "ok" ? "ok" : ""}`} key={p}>
                      <span className="stm-port-num" dir="ltr" title={st === "busy" ? t("Another program is using this port on this server") : ""}>
                        {p}
                        {st === "busy" && <em>{t("BUSY")}</em>}
                      </span>
                      <select
                        value={val}
                        onChange={(e) => setPortMode(n.id, p, e.target.value)}
                        title={t("Auto: best live method, new connections spread over methods with similar latency.")}
                      >
                        <option value="auto">{t("Auto")}</option>
                        {methods.map((m) => (
                          <option key={"p" + m.id} value={`pin:${m.id}`}>
                            {t("Pin")} {SHORT[m.id]}
                          </option>
                        ))}
                        {methods.map((m) => (
                          <option key={"f" + m.id} value={`pin_fallback:${m.id}`}>
                            {t("Pin + fallback")} {SHORT[m.id]} → {t("Auto")}
                          </option>
                        ))}
                      </select>
                      <span className="stm-port-via">{pm.current ? SHORT[pm.current] : "–"}</span>
                      <span className="stm-port-used" dir="ltr" title={`↑${fmtBytes(pt?.up || 0)} ↓${fmtBytes(pt?.down || 0)}`}>
                        {num(fmtBytes((pt?.up || 0) + (pt?.down || 0)))}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}

            <div className="stm-ports-edit">
              <input
                dir="ltr"
                value={draft ?? ports.join(", ")}
                onChange={(e) => setPortDraft((p) => ({ ...p, [n.id]: e.target.value }))}
                placeholder="2083, 2087, 8443"
                aria-label={t("FORWARDED PORTS")}
              />
              <button className="save-tunnel-btn" disabled={draft === undefined || busy === "ports:" + n.id} onClick={() => savePorts(n.id)}>
                <Save size={14} />
                <span>{busy === "ports:" + n.id ? t("Checking...") : t("Save Ports")}</span>
              </button>
            </div>
            {msg && <div className={`stm-port-msg ${msg.ok ? "ok" : "err"}`}>{msg.text}</div>}
          </section>
        </div>
      </article>
    );
  }

  function renderTransport(n: NodePeer, tc: TunnelConfig) {
    const k = `${n.id}:${tc.id}`;
    const d = draftOf(n, tc);
    const open = openMethod === tc.id;
    const disc = tc.last_discovery;
    const msg = tunnelMsg[k];
    const field = (label: string, key: keyof TunnelConfig, ph = "", ltr = true) => (
      <div className="form-field" key={String(key)}>
        <label>{t(label)}</label>
        <input
          dir={ltr ? "ltr" : undefined}
          value={String(d[key] ?? "")}
          placeholder={ph}
          onChange={(e) => editDraft(n, tc, { [key]: key === "listen_port" ? Number(e.target.value) || 0 : e.target.value } as Partial<TunnelConfig>)}
        />
      </div>
    );
    return (
      <article className={`tunnel-card ${open ? "expanded" : ""}`} key={tc.id}>
        <div className="tunnel-row">
          <button className="tunnel-expand" onClick={() => setOpenMethod(open ? null : tc.id)} aria-expanded={open}>
            <span className="tunnel-number">{String(tc.id).padStart(2, "0")}</span>
            <span className="tunnel-title">{tc.name}</span>
            <span className="proto-badge">{tc.traffic_type.toUpperCase()}</span>
            {open ? <ChevronDown size={17} /> : <ChevronRight size={17} />}
          </button>
          <button
            className={`switch ${tc.enabled ? "switch-on" : ""}`}
            onClick={() => saveTunnel(n, tc, { enabled: !tc.enabled })}
            role="switch"
            aria-checked={tc.enabled}
            title={t("Enable or disable this method for this node")}
          >
            <span />
          </button>
        </div>
        <div className="stm-tunnel-sub">
          <span className="port-chip" dir="ltr">:{tc.listen_port}</span>
          <span className="stm-note">{t(METHOD_NOTES[tc.id] || "")}</span>
          {views[n.id]?.methods?.find((m) => m.id === tc.id)?.remote_busy_port ? (
            <span className="disc-pill disc-fail">{t("Port busy on the remote server")}</span>
          ) : null}
          {disc && disc.tested_at && (
            <span className={`disc-pill ${disc.success ? "disc-ok" : "disc-fail"}`}>
              {t("Last test")}: {disc.success ? `${t("ok")} ${num(disc.latency_ms)}ms` : `${t("failed")}${disc.error_reason ? " (" + disc.error_reason + ")" : ""}`}
            </span>
          )}
          <button className="next-method-btn" onClick={() => pingTunnel(n, tc)} disabled={busy === "ping:" + k}>
            <Activity size={13} />
            <span>{busy === "ping:" + k ? t("Checking...") : t("Test")}</span>
          </button>
        </div>
        {open && (
          <div className="tunnel-settings">
            <div className="settings-grid">
              {field("CARRIER PORT (ON THE REMOTE SERVER)", "listen_port")}
              {(tc.id === 1 || tc.id === 8) && field("SNI", "sni", "www.example.com")}
              {tc.id === 1 && field("WEBSOCKET PATH", "ws_path", "/ws")}
              {tc.id === 28 && field("REALITY TARGET", "reality_dest", "www.microsoft.com:443")}
              {tc.id === 28 && field("REALITY SNI", "reality_sni", "www.microsoft.com")}
              {field("SPEED LIMIT (MB/s, 0 = unlimited)", "speed_limit_mbps", "0")}
            </div>
            <p className="stm-hint">{t("Forwarded ports are shared by all methods and edited in the Nodes tab.")}</p>
            <div className="settings-actions-row">
              <button className="save-tunnel-btn" onClick={() => saveTunnel(n, tc)} disabled={busy === "tun:" + k || !drafts[k]}>
                <Save size={14} />
                <span>{t("Save")}</span>
              </button>
              {msg && <span className={`stm-port-msg ${msg.ok ? "ok" : "err"}`}>{msg.text}</span>}
            </div>
          </div>
        )}
      </article>
    );
  }

  function renderTraffic() {
    const list = days.slice(-range);
    return (
      <section className="page-section">
        <div className="stm-traffic-head">
          <h3>{t("Daily traffic")}</h3>
          <div className="range-selector">
            {([7, 30] as const).map((r) => (
              <button key={r} className={`range-btn ${range === r ? "active" : ""}`} onClick={() => setRange(r)}>
                {t(r === 7 ? "7 days" : "30 days")}
              </button>
            ))}
          </div>
        </div>
        {list.length === 0 ? (
          <div className="empty-state">
            <p>{t("No data yet")}</p>
          </div>
        ) : (
          <div className="stm-chart-card">
            <BarChart
              data={list.map((d) => ({ date: d.date, a: d.rx_bytes, b: d.tx_bytes }))}
              labelA={t("Received")}
              labelB={t("Sent")}
              fmt={fmtBytes}
              num={num}
              height={220}
            />
          </div>
        )}

        <h3 className="stm-subhead">{t("Per node")}</h3>
        <div className="stm-node-table">
          {nodes.map((n) => {
            const tr = views[n.id]?.traffic;
            return (
              <div className="stm-node-line" key={n.id}>
                <b>{n.name}</b>
                <span dir="ltr">{t("Live")}: ↑{num(fmtBytes(tr?.up_bps || 0))}/s ↓{num(fmtBytes(tr?.down_bps || 0))}/s</span>
                <span dir="ltr">{t("TODAY")}: ↑{num(fmtBytes(tr?.today_up || 0))} ↓{num(fmtBytes(tr?.today_down || 0))}</span>
                <span dir="ltr">{t("MONTH")}: ↑{num(fmtBytes(tr?.month_up || 0))} ↓{num(fmtBytes(tr?.month_down || 0))}</span>
                <span dir="ltr">{t("TOTAL")}: ↑{num(fmtBytes(tr?.up || 0))} ↓{num(fmtBytes(tr?.down || 0))}</span>
              </div>
            );
          })}
        </div>
      </section>
    );
  }

  // ---- page ------------------------------------------------------------------------
  return (
    <div className={`app-shell ${lang === "fa" ? "rtl" : ""}`}>
      <header className="topbar">
        <div className="brand">
          <img className="brand-logo" src={logoUrl} alt="STmini" />
          <span dir="ltr">
            ST<span className="brand-light">mini</span>
          </span>
        </div>
        <div className="topbar-right" style={{ gap: 8 }}>
          {serverTime && (
            <span className="master-clock-pill" dir="ltr" style={{ whiteSpace: "nowrap", fontSize: 11.5, padding: "4px 9px" }}>
              {num(serverTime)}
            </span>
          )}
          <div className="stm-lang" role="group" aria-label={t("Language")}>
            <Languages size={14} />
            <button className={lang === "en" ? "active" : ""} onClick={() => chooseLang("en")}>EN</button>
            <button className={lang === "fa" ? "active" : ""} onClick={() => chooseLang("fa")}>فا</button>
          </div>
          <button className="icon-button" onClick={() => setDark(!dark)} title={t("Theme")} aria-label={t("Theme")}>
            {dark ? <Sun size={16} /> : <Moon size={16} />}
          </button>
          <button className="icon-button" onClick={logout} title={t("Log out")} aria-label={t("Log out")}>
            <LogOut size={16} />
          </button>
        </div>
      </header>

      <main className="main-content">
        {sys && (
          <div className="stm-sysbar">
            <div className="stm-sys-item">
              <span className="stm-sys-label">{t("SERVER CPU")}</span>
              <span className="stm-sys-value">{num(sys.cpu_pct.toFixed(0))}%</span>
              <span className="stm-meter">
                <span style={{ width: `${Math.min(100, sys.cpu_pct)}%` }} />
              </span>
              <span className="stm-sys-sub">
                {num(sys.cores)} {t("cores")} • {t("load")} {num(sys.load1.toFixed(2))}
              </span>
            </div>
            <div className="stm-sys-item">
              <span className="stm-sys-label">{t("SERVER RAM")}</span>
              <span className="stm-sys-value" dir="ltr">
                {num(fmtBytes(sys.mem_used))} / {num(fmtBytes(sys.mem_total))}
              </span>
              <span className="stm-meter">
                <span style={{ width: `${sys.mem_total ? Math.min(100, (100 * sys.mem_used) / sys.mem_total) : 0}%` }} />
              </span>
              <span className="stm-sys-sub">
                {t("up")} {num(fmtUptime(sys.uptime_sec))}
              </span>
            </div>
            <div className="stm-sys-item stm-sys-app">
              <span className="stm-sys-label">{t("STMINI")}</span>
              <span className="stm-sys-value" dir="ltr">
                {num(sys.app_cpu_pct.toFixed(1))}% • {num(fmtBytes(sys.app_rss))}
              </span>
              <span className="stm-sys-sub">
                {num(sys.active_conns)} {t("conns")} • {t("up")} {num(fmtUptime(sys.app_uptime_sec))}
              </span>
            </div>
          </div>
        )}

        <nav className="tab-bar">
          <button className={`tab-button ${tab === "nodes" ? "active" : ""}`} onClick={() => switchTab("nodes")}>
            <Server size={16} />
            <span>{t("Nodes")}</span>
          </button>
          <button className={`tab-button ${tab === "transports" ? "active" : ""}`} onClick={() => switchTab("transports")}>
            <Shield size={16} />
            <span>{t("Transports")}</span>
          </button>
          <button className={`tab-button ${tab === "traffic" ? "active" : ""}`} onClick={() => switchTab("traffic")}>
            <Activity size={16} />
            <span>{t("Traffic")}</span>
          </button>
        </nav>

        {tab === "nodes" && (
          <section className="page-section">
            <form className="add-server-form" onSubmit={addNode}>
              <div className="form-field name-field">
                <label htmlFor="n-name">{t("NODE NAME")}</label>
                <input id="n-name" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="DE-Frankfurt" autoComplete="off" />
              </div>
              <div className="form-field ip-field">
                <label htmlFor="n-ip">{t("REMOTE SERVER IP")}</label>
                <input id="n-ip" dir="ltr" value={newIP} onChange={(e) => setNewIP(e.target.value)} placeholder="198.51.100.12" autoComplete="off" />
              </div>
              <div className="form-field ip-field">
                <label htmlFor="n-ports">{t("FORWARDED PORTS")}</label>
                <input id="n-ports" dir="ltr" value={newPorts} onChange={(e) => setNewPorts(e.target.value)} placeholder="2083, 2087, 8443" autoComplete="off" />
              </div>
              <button className="add-button" type="submit" disabled={adding}>
                <Plus size={17} />
                <span>{adding ? t("Checking...") : t("Add Node")}</span>
              </button>
            </form>
            {formError && <div className="form-error-banner">{formError}</div>}

            <div className="section-divider" />
            <div className="list-heading">
              <span>{t("REMOTE NODES")}</span>
              <span className="item-count">{num(nodes.length)}</span>
            </div>
            {nodes.length === 0 ? (
              <div className="empty-state">
                <div className="empty-icon">
                  <Server size={23} />
                </div>
                <p>{t("No nodes yet. Add the remote server above.")}</p>
              </div>
            ) : (
              <div className="server-list">{nodes.map(renderNode)}</div>
            )}
          </section>
        )}

        {tab === "transports" && (
          <section className="page-section">
            {nodes.length === 0 ? (
              <div className="empty-state">
                <p>{t("No nodes yet.")}</p>
              </div>
            ) : (
              <>
                {nodes.length > 1 && (
                  <div className="stm-node-picker">
                    <span className="stm-tr-label">{t("NODE")}</span>
                    {nodes.map((n) => (
                      <button
                        key={n.id}
                        className={`range-btn ${n.id === selNode ? "active" : ""}`}
                        onClick={() => {
                          setSelNode(n.id);
                          localStorage.setItem("stmini_node", n.id);
                        }}
                      >
                        {n.name}
                      </button>
                    ))}
                  </div>
                )}
                {node && <div className="tunnel-list">{node.tunnels.map((tc) => renderTransport(node, tc))}</div>}
              </>
            )}
          </section>
        )}

        {tab === "traffic" && renderTraffic()}
      </main>

      <footer className="app-footer">
        <span dir="ltr">STMINI</span>
        <span dir="ltr">{version}</span>
      </footer>
    </div>
  );
}
