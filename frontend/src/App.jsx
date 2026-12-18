import { useEffect, useState, useCallback } from "react";
import { api } from "./api";
import "./index.css";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const TOOLS = ["nmap", "nuclei", "zap"];
const TOOL_LABEL = { nmap: "Nmap", nuclei: "Nuclei", zap: "ZAP" };

function Badge({ level }) {
  return <span className={`badge ${level}`}>{level}</span>;
}

function TargetForm({ onAdded, setError }) {
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const [authorised, setAuthorised] = useState(false);

  async function submit(e) {
    e.preventDefault();
    try {
      const target = await api.addTarget({ name, address, authorised });
      setName("");
      setAddress("");
      setAuthorised(false);
      onAdded(target.id);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <form onSubmit={submit} className="card">
      <h3>Add target</h3>
      <input
        aria-label="Target name"
        placeholder="Name"
        value={name}
        onChange={(e) => setName(e.target.value)}
        required
      />
      <input
        aria-label="Target address"
        placeholder="Address (host, host:port or URL)"
        value={address}
        onChange={(e) => setAddress(e.target.value)}
        required
      />
      <label className="check">
        <input
          type="checkbox"
          checked={authorised}
          onChange={(e) => setAuthorised(e.target.checked)}
        />
        I am authorised to scan this target
      </label>
      <button type="submit">Add</button>
    </form>
  );
}

function timeLabel(value) {
  if (!value) return "—";
  return new Date(value + "Z").toLocaleString(undefined, {
    dateStyle: "short",
    timeStyle: "short",
  });
}

function Findings({ summary, findings }) {
  return (
    <section className="card">
      <div className="section-head">
        <h3>Findings</h3>
        <span>{summary.total} total</span>
      </div>
      {findings.length ? (
        <>
          <p>
            Highest finding score <strong>{summary.overall_score} / 10</strong>
          </p>
          <div className="severity-strip">
            {SEVERITIES.filter((s) => summary.by_severity[s]).map((s) => (
              <span key={s}>
                <Badge level={s} /> {summary.by_severity[s]}
              </span>
            ))}
          </div>
          {findings.map((f) => (
            <details className="finding" key={f.id}>
              <summary>
                <strong>{f.title}</strong> <Badge level={f.severity} />
              </summary>
              <dl>
                {Object.entries({
                  Location: f.location,
                  Evidence: f.evidence,
                  OWASP: f.owasp_category,
                  Remediation: f.remediation,
                  Score: f.score,
                  Source: TOOL_LABEL[f.source] + " · #" + f.scan_id,
                }).map(([label, value]) => (
                  <div key={label}>
                    <dt>{label}</dt>
                    <dd>{value || (value === 0 ? "0" : "None recorded")}</dd>
                  </div>
                ))}
              </dl>
            </details>
          ))}
        </>
      ) : (
        <p>
          {summary.scans_included.length
            ? "Completed scans returned zero findings."
            : "No completed scans yet."}
        </p>
      )}
    </section>
  );
}

function Comparison({ id }) {
  const [changes, setChanges] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    api
      .changes(id)
      .then((c) => active && setChanges(c))
      .catch((e) => active && setError(e.message));
    return () => {
      active = false;
    };
  }, [id]);
  if (!changes) return <p>{error || "Loading comparison…"}</p>;
  if (!changes.previous_id) return <p>First completed run for this tool.</p>;
  return (
    <p>
      Since scan #{changes.previous_id} · {changes.new} new ·{" "}
      {changes.seen_again} seen again · {changes.no_longer_observed} no longer
      observed
    </p>
  );
}

function ScanTimer({ scan, round = false }) {
  const running = scan?.status === "running" && Boolean(scan.started_at);
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!running) return;
    const interval = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(interval);
  }, [running]);

  const end = scan?.finished_at
    ? Date.parse(scan.finished_at + "Z")
    : running
      ? now
      : null;
  const seconds =
    scan?.started_at && end !== null
      ? Math.max(
          0,
          Math.floor((end - Date.parse(scan.started_at + "Z")) / 1000),
        )
      : null;
  const pad = (n) => String(n).padStart(2, "0");
  let label = "—";
  if (seconds !== null) {
    const hours = Math.floor(seconds / 3600);
    label =
      (hours ? hours + ":" : "") +
      pad(Math.floor(seconds / 60) % 60) +
      ":" +
      pad(seconds % 60);
  }
  if (!round)
    return (
      <span className="elapsed" aria-label={"Run time " + label}>
        {label}
      </span>
    );

  return (
    <div className="stopwatch-panel">
      <div
        className={"stopwatch" + (running ? " ticking" : "")}
        style={{ "--angle": ((seconds ?? 0) % 60) * 6 + "deg" }}
      >
        <div className="watch-face">
          <span>Run time</span>
          <strong className="elapsed" role="timer" aria-live="off">
            {label}
          </strong>
        </div>
      </div>
      {scan && (
        <small>
          {TOOL_LABEL[scan.tool]} #{scan.id} · {scan.status}
        </small>
      )}
    </div>
  );
}

function ScanList({ scans }) {
  const [compare, setCompare] = useState(null);
  return (
    <section className="card">
      <h3>Scan history</h3>
      {scans.length ? (
        <table>
          <thead>
            <tr>
              <th>Scan</th>
              <th>Status</th>
              <th>Requested</th>
              <th>Duration</th>
              <th>Findings</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.id}>
                <td>
                  {TOOL_LABEL[s.tool]} #{s.id}
                </td>
                <td>
                  <span className={`status ${s.status}`}>{s.status}</span>
                  {s.error && <p>{s.error}</p>}
                </td>
                <td>{timeLabel(s.queued_at || s.started_at)}</td>
                <td>
                  <ScanTimer scan={s} />
                </td>
                <td>
                  {s.status === "completed" ? (
                    <>
                      {s.findings}{" "}
                      <button
                        className="link"
                        onClick={() =>
                          setCompare(compare === s.id ? null : s.id)
                        }
                      >
                        Compare #{s.id}
                      </button>
                      {compare === s.id && <Comparison id={s.id} />}
                    </>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p>No scans yet.</p>
      )}
    </section>
  );
}

function Schedules({ target, setError, zapAvailable }) {
  const [items, setItems] = useState([]);
  const [tool, setTool] = useState("nmap");
  const [minutes, setMinutes] = useState(1440);

  const load = useCallback(
    () =>
      api
        .schedules()
        .then(setItems)
        .catch((err) => setError(err.message)),
    [setError],
  );
  useEffect(() => {
    load();
  }, [load]);

  async function add() {
    try {
      await api.addSchedule({
        target_id: target.id,
        tool,
        interval_minutes: Number(minutes),
      });
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="card">
      <h3>Scheduled scans</h3>
      <div className="row">
        <select
          aria-label="Scheduled scanner"
          value={tool}
          onChange={(e) => setTool(e.target.value)}
        >
          {TOOLS.map((t) => (
            <option key={t} disabled={t === "zap" && !zapAvailable}>
              {t}
            </option>
          ))}
        </select>
        <span>every</span>
        <input
          aria-label="Interval in minutes"
          type="number"
          min="1"
          max="10080"
          value={minutes}
          style={{ width: 90 }}
          onChange={(e) => setMinutes(e.target.value)}
        />
        <span>minutes</span>
        <button disabled={tool === "zap" && !zapAvailable} onClick={add}>
          Schedule
        </button>
      </div>
      <ul>
        {items
          .filter((s) => s.target_id === target.id)
          .map((s) => (
            <li key={s.id}>
              {s.tool} every {s.interval_minutes} min{" "}
              <button
                className="link"
                onClick={() =>
                  api
                    .deleteSchedule(s.id)
                    .then(load)
                    .catch((err) => setError(err.message))
                }
              >
                remove
              </button>
            </li>
          ))}
      </ul>
    </div>
  );
}

function TargetView({ target, onRemoved }) {
  const [data, setData] = useState(null);
  const [zapAvailable, setZapAvailable] = useState(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("Overview");
  const [tool, setTool] = useState("nmap");
  const [submitting, setSubmitting] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let active = true;
    async function refreshAvailability() {
      try {
        const status = await api.tools();
        if (active) setZapAvailable(status.zap_available);
      } catch {
        if (active) setZapAvailable(null);
      }
    }
    refreshAvailability();
    const availabilityTimer = setInterval(refreshAvailability, 60000);
    let timer;
    let findingCache = new Map();
    async function refresh() {
      try {
        const [scans, summary] = await Promise.all([
          api.scans(target.id),
          api.summary(target.id),
        ]);
        const batches = await Promise.all(
          summary.scans_included.map(async (id) => [
            id,
            findingCache.get(id) ?? (await api.findings(id)),
          ]),
        );
        if (!active) return;
        findingCache = new Map(batches);
        const findings = batches
          .flatMap(([, rows]) => rows)
          .sort((a, b) => b.score - a.score);
        setData({ scans, summary, findings });
        const running = scans.some((s) =>
          ["pending", "running"].includes(s.status),
        );
        timer = setTimeout(refresh, running ? 3000 : 60000);
      } catch (e) {
        if (active) {
          setError(e.message);
          timer = setTimeout(refresh, 15000);
        }
      }
    }
    refresh();
    return () => {
      active = false;
      clearTimeout(timer);
      clearInterval(availabilityTimer);
    };
  }, [target.id, revision]);

  async function start() {
    setSubmitting(true);
    try {
      await api.startScan(target.id, tool);
      setTab("Scan history");
      setRevision((r) => r + 1);
    } catch (e) {
      setError(e.message);
    } finally {
      setSubmitting(false);
    }
  }

  async function remove() {
    if (!window.confirm(`Remove ${target.name} from the dashboard and stop its schedules? Past scan reports will be kept.`)) return;
    setRemoving(true);
    try {
      await api.removeTarget(target.id);
      await onRemoved();
    } catch (e) {
      setError(e.message);
    } finally {
      setRemoving(false);
    }
  }

  const timedScan =
    data?.scans.find((scan) => scan.status === "running") ?? data?.scans[0];
  const coverage = data?.summary.coverage ?? [];
  const last = coverage
    .map((s) => s.finished_at)
    .filter(Boolean)
    .sort()
    .at(-1);
  return (
    <main>
      <section className="target-head">
        <div className="target-info">
          <p className="target-addr">{target.address}</p>
          <h2>{target.name}</h2>
          <p className="muted">
            {last
              ? "Last completed " + timeLabel(last)
              : data
                ? "No completed scans yet"
                : "Loading scan history…"}
          </p>
          <div className="row">
            <select
              aria-label="Scanner"
              value={tool}
              onChange={(e) => setTool(e.target.value)}
            >
              {TOOLS.map((t) => (
                <option
                  key={t}
                  value={t}
                  disabled={t === "zap" && !zapAvailable}
                >
                  {TOOL_LABEL[t]}
                  {t === "zap" && !zapAvailable ? " · unavailable" : ""}
                </option>
              ))}
            </select>
            <button
              disabled={submitting || (tool === "zap" && !zapAvailable)}
              onClick={start}
            >
              {submitting ? "Submitting…" : "Run scan"}
            </button>
            <a className="button secondary" href={api.reportUrl(target.id)}>
              Download PDF
            </a>
            <button className="link" disabled={removing} onClick={remove}>
              {removing ? "Removing…" : "Remove target"}
            </button>
          </div>
        </div>
        <ScanTimer key={timedScan?.id ?? "empty"} scan={timedScan} round />
      </section>
      {error && (
        <p className="error" role="alert">
          {error} <button onClick={() => setError("")}>Dismiss</button>
        </p>
      )}
      <nav className="view-tabs" aria-label="Target views">
        {["Overview", "Scan history", "Schedules"].map((t) => (
          <button
            key={t}
            aria-current={t === tab ? "page" : undefined}
            onClick={() => setTab(t)}
          >
            {t}
          </button>
        ))}
      </nav>
      {tab === "Overview" && data && (
        <>
          <section className="card">
            <h3>Scanner coverage</h3>
            <div className="coverage">
              {TOOLS.map((t) => {
                const scan = coverage.find((s) => s.tool === t);
                return (
                  <div key={t}>
                    <strong>{TOOL_LABEL[t]}</strong>
                    <p>
                      {t === "zap" && !zapAvailable
                        ? "Unavailable"
                        : scan
                          ? "Completed"
                          : "No completed scan"}
                    </p>
                    {scan && (
                      <small>
                        #{scan.id} · {scan.findings} findings ·{" "}
                        {timeLabel(scan.finished_at)}
                      </small>
                    )}
                  </div>
                );
              })}
            </div>
          </section>
          <Findings summary={data.summary} findings={data.findings} />
        </>
      )}
      {tab === "Scan history" && data && <ScanList scans={data.scans} />}
      {tab === "Schedules" && (
        <Schedules
          target={target}
          setError={setError}
          zapAvailable={zapAvailable}
        />
      )}
    </main>
  );
}

export default function App() {
  const [targets, setTargets] = useState([]);
  const [selected, setSelected] = useState(null);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(
    (id) =>
      api
        .targets()
        .then((items) => {
          setTargets(items);
          setSelected((current) => items.find(t => t.id === (id ?? current))?.id ?? items[0]?.id);
          setAdding(items.length === 0);
        })
        .catch((e) => setError(e.message)),
    [],
  );
  useEffect(() => {
    load();
  }, [load]);
  const target = targets.find((t) => t.id === selected);
  return (
    <div className="app">
      <header>
        <div className="brand">
          <span aria-hidden="true">⬡</span>
          <h1>Shield VulnScan</h1>
        </div>
      </header>
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      <div className="layout">
        <aside>
          <div className="card">
            <div className="section-head">
              <h3>Targets</h3>
              <button className="link" onClick={() => setAdding((a) => !a)}>
                {adding ? "Close" : "Add target"}
              </button>
            </div>
            {adding && <TargetForm onAdded={load} setError={setError} />}
            <div className="target-list">
              {targets.map((t) => (
                <button
                  key={t.id}
                  className={`target ${t.id === selected ? "active" : ""}`}
                  onClick={() => setSelected(t.id)}
                >
                  <span className="target-name">{t.name}</span>
                  <span className="target-addr">{t.address}</span>
                </button>
              ))}
            </div>
            {targets.length > 0 && (
              <select
                className="mobile-targets"
                aria-label="Selected target"
                value={selected}
                onChange={(e) => setSelected(Number(e.target.value))}
              >
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            )}
          </div>
        </aside>
        {target ? (
          <TargetView key={target.id} target={target} onRemoved={load} />
        ) : (
          <main className="empty">Add an authorised target to begin.</main>
        )}
      </div>
    </div>
  );
}
