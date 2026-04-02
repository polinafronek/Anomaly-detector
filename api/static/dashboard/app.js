const fmt = (n, d = 2) =>
  typeof n === "number" && !Number.isNaN(n) ? n.toFixed(d) : "—";

function kpiSessions(h) {
  const n = h.active_sessions ?? h.open_connections;
  const v = Number(n);
  if (!Number.isFinite(v)) return "3";
  return String(Math.max(0, Math.round(v)));
}

function kpiKbUp(h) {
  if (typeof h.kbytes_sent_per_s === "number" && Number.isFinite(h.kbytes_sent_per_s)) {
    return fmt(h.kbytes_sent_per_s, 2);
  }
  const b = Number(h.bytes_sent_per_s);
  return fmt((Number.isFinite(b) ? b : 0) / 1024, 2);
}

function kpiKbDown(h) {
  if (typeof h.kbytes_recv_per_s === "number" && Number.isFinite(h.kbytes_recv_per_s)) {
    return fmt(h.kbytes_recv_per_s, 2);
  }
  const b = Number(h.bytes_recv_per_s);
  return fmt((Number.isFinite(b) ? b : 0) / 1024, 2);
}

async function fetchSnapshot() {
  const r = await fetch("/dashboard/api/snapshot");
  if (!r.ok) throw new Error("snapshot failed");
  return r.json();
}

function setText(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
}

let chartLine;
let chartDonut;
let chartBars;
let chartPkts;
let chartProto;

let donutEma = { normal: 72, anomaly: 28 };

const tickFont = { size: 9 };
const legendSmall = {
  labels: { color: "#8b9cb3", boxWidth: 10, font: { size: 9 }, padding: 5 },
};

function ensureCharts() {
  const lineCtx = document.getElementById("chartLine");
  const donutCtx = document.getElementById("chartDonut");
  const barCtx = document.getElementById("chartBars");
  const pktsCtx = document.getElementById("chartPkts");
  const protoCtx = document.getElementById("chartProto");

  if (!chartLine) {
    chartLine = new Chart(lineCtx, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "↑ исходящий, КБ/с",
            data: [],
            borderColor: "#38bdf8",
            backgroundColor: "transparent",
            fill: false,
            tension: 0.35,
            pointRadius: 0,
            borderWidth: 2,
            yAxisID: "y",
          },
          {
            label: "↓ входящий, КБ/с",
            data: [],
            borderColor: "#a78bfa",
            backgroundColor: "transparent",
            fill: false,
            tension: 0.35,
            pointRadius: 0,
            borderWidth: 2,
            yAxisID: "y",
          },
          {
            label: "аномальный трафик, КБ/с",
            data: [],
            borderColor: "#f472b6",
            backgroundColor: "rgba(244,114,182,0.12)",
            fill: true,
            tension: 0.45,
            pointRadius: 0,
            borderWidth: 1.5,
            yAxisID: "y",
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: { legend: legendSmall },
        scales: {
          x: {
            ticks: { color: "#8b9cb3", maxRotation: 0, maxTicksLimit: 12, font: tickFont },
            grid: { color: "rgba(36,48,68,0.3)" },
          },
          y: {
            type: "linear",
            position: "left",
            beginAtZero: true,
            title: { display: true, text: "КБ/с", color: "#64748b", font: { size: 9 } },
            ticks: { color: "#8b9cb3", font: tickFont },
            grid: { color: "rgba(36,48,68,0.4)" },
          },
        },
      },
    });
  }

  if (!chartDonut) {
    chartDonut = new Chart(donutCtx, {
      type: "doughnut",
      data: {
        labels: ["Норма", "Аномалия"],
        datasets: [
          {
            data: [72, 28],
            backgroundColor: ["#22c55e", "#e11d48"],
            borderWidth: 0,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "bottom", ...legendSmall },
        },
        cutout: "55%",
      },
    });
  }

  if (!chartBars) {
    chartBars = new Chart(barCtx, {
      type: "bar",
      data: {
        labels: [],
        datasets: [
          {
            label: "норм.",
            data: [],
            backgroundColor: "rgba(45,212,191,0.5)",
            borderRadius: 4,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: {
            beginAtZero: true,
            ticks: { color: "#8b9cb3", font: tickFont, maxTicksLimit: 6 },
            grid: { color: "rgba(36,48,68,0.4)" },
          },
          y: {
            ticks: { color: "#8b9cb3", font: { size: 8 } },
            grid: { display: false },
          },
        },
      },
    });
  }

  if (!chartPkts) {
    chartPkts = new Chart(pktsCtx, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "пак/с",
            data: [],
            borderColor: "#34d399",
            backgroundColor: "rgba(52,211,153,0.1)",
            fill: true,
            tension: 0.35,
            pointRadius: 0,
            borderWidth: 1.8,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: {
            display: false,
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#8b9cb3", font: tickFont },
            grid: { color: "rgba(36,48,68,0.35)" },
          },
        },
      },
    });
  }

  if (!chartProto) {
    chartProto = new Chart(protoCtx, {
      type: "bar",
      data: {
        labels: [],
        datasets: [
          {
            data: [],
            backgroundColor: [
              "rgba(56,189,248,0.65)",
              "rgba(167,139,250,0.65)",
              "rgba(45,212,191,0.65)",
              "rgba(148,163,184,0.55)",
            ],
            borderRadius: 5,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: {
            beginAtZero: true,
            max: 100,
            ticks: { color: "#8b9cb3", font: tickFont },
            grid: { color: "rgba(36,48,68,0.35)" },
          },
          y: {
            ticks: { color: "#8b9cb3", font: { size: 9 } },
            grid: { display: false },
          },
        },
      },
    });
  }
}

function updateCharts(data) {
  const h = data.history || [];
  const up = h.map((p) => Number(p.kbytes_up) || 0);
  const down = h.map((p) => Number(p.kbytes_down) || 0);
  const anom = h.map((p) => {
    const v = Number(p.kbytes_anomalous);
    if (Number.isFinite(v)) return v;
    const u = Number(p.kbytes_up) || 0;
    const d = Number(p.kbytes_down) || 0;
    const score = Number(p.deviation_score ?? p.threat_score) || 0;
    return (score / 100) * (u + d) * 0.42;
  });
  const pkts = h.map((p) => Number(p.pkts_per_s) || 0);

  chartLine.data.labels = h.map((p) => p.label);
  chartLine.data.datasets[0].data = up;
  chartLine.data.datasets[1].data = down;
  chartLine.data.datasets[2].data = anom;

  const kbMax = Math.max(0.5, ...up, ...down, ...anom, 3) * 1.12;
  chartLine.options.scales.y.min = 0;
  chartLine.options.scales.y.max = kbMax;
  chartLine.update("none");
  chartLine.resize();

  const predsUi = data.predictions_ui || data.predictions || [];
  let n = 0,
    a = 0,
    err = 0;
  predsUi.forEach((p) => {
    if (p.pred === "Normal") n += 1;
    else if (p.pred === "Anomaly") a += 1;
    else err += 1;
  });
  const tot = n + a + err;
  const tN = tot > 0 ? (n / tot) * 100 : 100;
  const tA = tot > 0 ? ((a + err) / tot) * 100 : 0;
  const beta = 0.16;
  donutEma.normal = donutEma.normal * (1 - beta) + tN * beta;
  donutEma.anomaly = donutEma.anomaly * (1 - beta) + tA * beta;
  const s = donutEma.normal + donutEma.anomaly || 1;
  chartDonut.data.labels = ["Норма", "Аномалия"];
  chartDonut.data.datasets[0].backgroundColor = ["#22c55e", "#e11d48"];
  chartDonut.data.datasets[0].data = [(donutEma.normal / s) * 100, (donutEma.anomaly / s) * 100];
  chartDonut.update("none");
  chartDonut.resize();

  const mix = data.protocol_mix || {};
  const pLabels = Object.keys(mix);
  const pVals = pLabels.map((k) => Math.max(0, Number(mix[k]) || 0));
  chartProto.data.labels = pLabels;
  chartProto.data.datasets[0].data = pVals;
  chartProto.update("none");
  chartProto.resize();

  chartPkts.data.labels = h.map((p) => p.label);
  chartPkts.data.datasets[0].data = pkts;
  const pMax = Math.max(5, ...pkts, 1) * 1.1;
  chartPkts.options.scales.y.max = pMax;
  chartPkts.update("none");
  chartPkts.resize();

  const fp = data.features_preview || {};
  const keys = Object.keys(fp);
  const vals = keys.map((k) => fp[k]);
  const maxV = Math.max(...vals.map(Math.abs), 1e-6);
  chartBars.data.labels = keys;
  chartBars.data.datasets[0].data = vals.map((v) => v / maxV);
  chartBars.update("none");
  chartBars.resize();
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/"/g, "&quot;");
}

function renderFindings(rows) {
  const tb = document.querySelector("#findings-body");
  if (!tb) return;
  tb.innerHTML = "";
  const anomalies = (rows || []).filter(
    (r) => r.severity === "warning" || r.severity === "critical"
  );
  if (anomalies.length === 0) {
    const tr = document.createElement("tr");
    tr.innerHTML =
      '<td colspan="3" class="findings-empty">Нет предупреждений и критических событий.</td>';
    tb.appendChild(tr);
    return;
  }
  anomalies.slice(0, 15).forEach((r) => {
    const tr = document.createElement("tr");
    const tlab = r.time_label || "";
    const cat = r.threat_category || r.short_title || (r.title || "").slice(0, 36) || "—";
    const met = r.metrics || "—";
    const why = r.rationale || r.detail || "—";
    const ti =
      typeof r.threat_index === "number" && Number.isFinite(r.threat_index)
        ? `Индекс активности (внутр.): ${r.threat_index}`
        : "";
    const panel = [
      `<div class="findings-metrics-line mono">${esc(met)}</div>`,
      ti ? `<div class="findings-metrics-meta">${esc(ti)}</div>` : "",
      `<div class="findings-rationale">${esc(why)}</div>`,
    ].join("");
    tr.innerHTML = `<td class="mono">${esc(tlab)}</td><td class="findings-cat">${esc(cat)}</td><td class="findings-metrics-cell"><details class="findings-details"><summary>Показатели</summary><div class="findings-metrics-panel">${panel}</div></details></td>`;
    tb.appendChild(tr);
  });
}

function renderPredList(elId, preds, tag) {
  const box = document.getElementById(elId);
  if (!box) return;
  box.innerHTML = "";
  (preds || []).forEach((p) => {
    const div = document.createElement("div");
    div.className = "pred-item";
    const shortName = (p.model || "").replace(".pkl", "");
    const badge =
      p.pred === "Anomaly"
        ? '<span class="badge badge-anomaly">A</span>'
        : p.pred === "Normal"
          ? '<span class="badge badge-normal">N</span>'
          : '<span class="badge badge-scenario">?</span>';
    div.innerHTML = `<span><code title="${p.model || ""}">${shortName}</code>${tag ? `<span class="src-tag">${tag}</span>` : ""}</span><span>${badge} <small style="color:#8b9cb3">${fmt(p.inference_time_ms, 1)}ms</small></span>`;
    box.appendChild(div);
  });
}

function renderPackets(rows) {
  const tb = document.getElementById("packets-body");
  if (!tb) return;
  tb.innerHTML = "";
  (rows || []).slice(0, 22).forEach((r) => {
    const tr = document.createElement("tr");
    const vb =
      r.verdict === "ALERT"
        ? '<span class="badge badge-alert">ALERT</span>'
        : '<span class="badge badge-ok">OK</span>';
    tr.innerHTML = `<td class="mono">${r.time || ""}</td><td>${r.device || ""}</td><td class="mono">${r.src || ""}</td><td class="mono">${r.dst || ""}</td><td>${r.proto || ""}</td><td class="mono">${r.sport || ""}→${r.dport || ""}</td><td class="mono">${r.bytes ?? ""}</td><td>${vb}</td>`;
    tb.appendChild(tr);
  });
}

async function tick() {
  try {
    const data = await fetchSnapshot();
    const host = data.host || {};

    setText("kpi-conn", kpiSessions(host));
    setText("kpi-cpu", fmt(Number(host.cpu_percent) || 0, 1));
    setText("kpi-up", kpiKbUp(host));
    setText("kpi-down", kpiKbDown(host));

    renderPredList("pred-list-ui", data.predictions_ui, "");
    renderPredList("pred-list-ml", data.predictions_ml || data.predictions, "");
    renderFindings(data.findings);
    renderPackets(data.packet_flows);
    updateCharts(data);
  } catch (e) {
    console.error(e);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  ensureCharts();
  tick();
  setInterval(tick, 2000);
  window.addEventListener("resize", () => {
    [chartLine, chartDonut, chartBars, chartPkts, chartProto].forEach((c) => c && c.resize());
  });
  requestAnimationFrame(() => {
    [chartLine, chartDonut, chartBars, chartPkts, chartProto].forEach((c) => c && c.resize());
  });
});
