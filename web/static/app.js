(() => {
  const state = {
    sourceMode: "sample", // "sample" | "upload"
    selectedFile: null,
    totalChunks: 0,
    verifiedCount: 0,
    resumedCount: 0,
    nackCount: 0,
    activeSessionId: null,
    transferring: false,
    startedAtMs: 0,
    fileSize: 0,
    logLimit: 140,
  };

  const $ = (id) => document.getElementById(id);

  // --- Tabs ---
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`tab-${btn.dataset.tab}`).classList.add("active");
      if (btn.dataset.tab === "audit") {
        loadHistory();
      }
    });
  });

  // --- Source Mode Toggle ---
  $("mode-sample-btn").addEventListener("click", () => {
    state.sourceMode = "sample";
    $("mode-sample-btn").classList.add("active");
    $("mode-upload-btn").classList.remove("active");
    $("sample-picker").classList.remove("hidden");
    $("upload-picker").classList.add("hidden");
  });

  $("mode-upload-btn").addEventListener("click", () => {
    state.sourceMode = "upload";
    $("mode-upload-btn").classList.add("active");
    $("mode-sample-btn").classList.remove("active");
    $("upload-picker").classList.remove("hidden");
    $("sample-picker").classList.add("hidden");
  });

  // --- File Dropzone ---
  const dropzone = $("file-dropzone");
  const fileInput = $("file-input");

  function setSelectedFile(file) {
    if (!file) return;
    state.selectedFile = file;
    $("dropzone-text").textContent = file.name;
    $("dropzone-meta").textContent = `${formatBytes(file.size)} — Sẵn sàng truyền qua NGTP TCP Socket`;
  }

  fileInput.addEventListener("change", (e) => {
    if (e.target.files && e.target.files[0]) setSelectedFile(e.target.files[0]);
  });

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) setSelectedFile(e.dataTransfer.files[0]);
  });

  // --- Sliders ---
  $("corrupt-rate").addEventListener("input", (e) => {
    $("corrupt-rate-val").textContent = `${e.target.value}%`;
  });
  $("latency-ms").addEventListener("input", (e) => {
    $("latency-ms-val").textContent = `${e.target.value} ms`;
  });

  // --- Quick Presets ---
  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const p = btn.dataset.preset;
      $("simulate-e2e-tamper").checked = false;
      $("corrupt-on-retry").checked = false;
      $("enable-resume").checked = true;

      if (p === "clean") {
        $("corrupt-rate").value = 0;
        $("corrupt-rate-val").textContent = "0%";
        $("latency-ms").value = 15;
        $("latency-ms-val").textContent = "15 ms";
        $("client-hmac-key").value = "";
        await syncServerHmac("");
      } else if (p === "arq") {
        $("corrupt-rate").value = 25;
        $("corrupt-rate-val").textContent = "25%";
        $("latency-ms").value = 30;
        $("latency-ms-val").textContent = "30 ms";
        $("client-hmac-key").value = "";
        await syncServerHmac("");
      } else if (p === "e2e") {
        $("corrupt-rate").value = 0;
        $("corrupt-rate-val").textContent = "0%";
        $("latency-ms").value = 15;
        $("latency-ms-val").textContent = "15 ms";
        $("simulate-e2e-tamper").checked = true;
        $("client-hmac-key").value = "";
        await syncServerHmac("");
      } else if (p === "hmac") {
        $("corrupt-rate").value = 10;
        $("corrupt-rate-val").textContent = "10%";
        $("latency-ms").value = 20;
        $("latency-ms-val").textContent = "20 ms";
        const key = "LTMMT-SECRET-2026";
        $("client-hmac-key").value = key;
        await syncServerHmac(key);
      }
    });
  });

  // --- Sync HMAC Secret to Server ---
  async function syncServerHmac(secret) {
    const res = await fetch("/api/server/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hmac_secret: secret }),
    });
    const data = await res.json();
    updateServerStatusUI(data);
  }

  $("sync-hmac-btn").addEventListener("click", async () => {
    await syncServerHmac($("client-hmac-key").value);
  });

  // --- Transfer Execution ---
  async function launchTransfer({ stopHalfway = false } = {}) {
    if (state.transferring) return;

    const host = $("target-host").value.trim() || "127.0.0.1";
    const port = parseInt($("target-port").value, 10) || 9000;
    const chunkSize = parseInt($("chunk-size-select").value, 10) || 16384;
    const corruptRate = parseFloat($("corrupt-rate").value) || 0;
    const latencyMs = parseInt($("latency-ms").value, 10) || 0;
    const enableResume = $("enable-resume").checked;
    const simulateE2eTamper = $("simulate-e2e-tamper").checked;
    const corruptOnRetry = $("corrupt-on-retry").checked;
    const hmacSecret = $("client-hmac-key").value.trim();

    let stopAfterChunks = null;
    if (stopHalfway) {
      let approxSize = 0;
      if (state.sourceMode === "sample") {
        approxSize = parseInt($("sample-size-select").value, 10) * 1024;
      } else if (state.selectedFile) {
        approxSize = state.selectedFile.size;
      }
      const approxChunks = Math.max(2, Math.ceil(approxSize / chunkSize));
      stopAfterChunks = Math.max(1, Math.floor(approxChunks / 2));
    }

    setTransferBusy(true);
    resetTelemetryForNewRun();

    try {
      if (state.sourceMode === "sample") {
        const sizeKb = parseInt($("sample-size-select").value, 10) || 512;
        const res = await fetch("/api/transfer/sample", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            size_kb: sizeKb,
            deterministic: true,
            host,
            port,
            chunk_size: chunkSize,
            corrupt_rate: corruptRate,
            latency_ms: latencyMs,
            enable_resume: enableResume,
            simulate_e2e_tamper: simulateE2eTamper,
            corrupt_on_retry: corruptOnRetry,
            hmac_secret: hmacSecret,
            stop_after_chunks: stopAfterChunks,
          }),
        });
        if (!res.ok) throw new Error((await res.json()).error || "Failed to start sample transfer");
      } else {
        if (!state.selectedFile) {
          alert("Vui lòng chọn một file từ máy tính trước khi truyền.");
          setTransferBusy(false);
          return;
        }
        const qs = new URLSearchParams({
          filename: state.selectedFile.name,
          host,
          port: String(port),
          chunk_size: String(chunkSize),
          corrupt_rate: String(corruptRate),
          latency_ms: String(latencyMs),
          enable_resume: String(enableResume),
          simulate_e2e_tamper: String(simulateE2eTamper),
          corrupt_on_retry: String(corruptOnRetry),
          hmac_secret: hmacSecret,
          stop_after_chunks: stopAfterChunks ? String(stopAfterChunks) : "",
        });
        const res = await fetch(`/api/transfer/upload?${qs.toString()}`, {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: state.selectedFile,
        });
        if (!res.ok) throw new Error((await res.json()).error || "Upload failed");
      }
    } catch (err) {
      setVerdict("LỖI KHỞI CHẠY", "status-err");
      alert(err.message);
      setTransferBusy(false);
    }
  }

  $("start-transfer-btn").addEventListener("click", () => launchTransfer({ stopHalfway: false }));
  $("interrupt-resume-btn").addEventListener("click", () => launchTransfer({ stopHalfway: true }));
  $("clear-log-btn").addEventListener("click", () => {
    $("packet-log-body").innerHTML = '<tr><td colspan="7" class="empty-cell">Đã xóa log hiển thị.</td></tr>';
  });
  $("refresh-history-btn").addEventListener("click", loadHistory);

  // --- Chunk Matrix Helpers ---
  function initChunkMatrix(total) {
    state.totalChunks = total;
    state.verifiedCount = 0;
    state.resumedCount = 0;
    state.nackCount = 0;
    const container = $("chunk-matrix");
    container.innerHTML = "";
    if (total === 0) {
      container.innerHTML = '<div class="empty-state">File rỗng (0 bytes, 0 chunks) — Kiểm định SHA-256 trực tiếp.</div>';
      return;
    }
    const frag = document.createDocumentFragment();
    for (let i = 0; i < total; i++) {
      const cell = document.createElement("div");
      cell.className = "chunk-cell st-pending";
      cell.id = `chunk-cell-${i}`;
      cell.textContent = i;
      cell.title = `Chunk #${i}: Đang chờ`;
      frag.appendChild(cell);
    }
    container.appendChild(frag);
    updateProgressKPI();
  }

  function setChunkState(seq, statusClass, title) {
    const cell = $(`chunk-cell-${seq}`);
    if (!cell) return;
    cell.className = `chunk-cell ${statusClass}`;
    if (title) cell.title = title;
  }

  function updateProgressKPI() {
    const done = Math.min(state.totalChunks, state.verifiedCount + state.resumedCount);
    $("kpi-progress").textContent = `${done} / ${state.totalChunks}`;
    const pct = state.totalChunks > 0 ? Math.round((done / state.totalChunks) * 100) : 0;
    $("progress-bar").style.width = `${pct}%`;
    $("kpi-nacks").textContent = String(state.nackCount);
    $("kpi-resumed").textContent = `Resume bỏ qua: ${state.resumedCount}`;
  }

  function setVerdict(text, cls) {
    const el = $("kpi-verdict");
    el.textContent = text;
    el.className = `kpi-value ${cls}`;
  }

  function setTransferBusy(busy) {
    state.transferring = busy;
    $("start-transfer-btn").disabled = busy;
    $("interrupt-resume-btn").disabled = busy;
  }

  function resetTelemetryForNewRun() {
    state.startedAtMs = performance.now();
    setVerdict("ĐANG TRUYỀN...", "status-running");
    $("kpi-speed").textContent = "0.00 MB/s";
    $("kpi-rtt").textContent = "RTT TB: — ms";
    $("report-badge").textContent = "Đang chờ VERIFY_RESULT...";
    $("rep-client-sha").textContent = "—";
    $("rep-client-sha").className = "hash-code";
    $("rep-server-sha").textContent = "—";
    $("rep-server-sha").className = "hash-code";
    $("rep-sha-match").textContent = "—";
    $("rep-md5-crc").textContent = "—";
    $("rep-hmac-status").textContent = "—";
  }

  function appendPacketRow(ev) {
    const tbody = $("packet-log-body");
    if (tbody.querySelector(".empty-cell")) tbody.innerHTML = "";
    const d = ev.data;
    const hdr = d.header || {};
    const timeStr = new Date(ev.ts).toLocaleTimeString("vi-VN", { hour12: false });
    const dirCls = d.direction === "C->S" ? "dir-cs" : "dir-sc";
    const dirLabel = d.direction === "C->S" ? "C → S" : "S → C";
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${timeStr}</td>
      <td class="${dirCls}">${dirLabel}</td>
      <td><span class="msg-badge msg-${hdr.msg_type || ""}">${hdr.msg_type || "?"}</span></td>
      <td>${hdr.seq_num ?? "—"}</td>
      <td>${hdr.payload_len ?? 0}</td>
      <td>${hdr.checksum_hex || "—"}</td>
      <td>${escapeHtml(d.detail || "")}</td>
    `;
    tbody.prepend(tr);
    while (tbody.children.length > state.logLimit) {
      tbody.removeChild(tbody.lastChild);
    }
  }

  function renderVerificationReport(rep) {
    if (!rep || !rep.client_sha256) return;
    const shaOk = Boolean(rep.sha256_match);
    $("rep-client-sha").textContent = rep.client_sha256;
    $("rep-server-sha").textContent = rep.server_sha256;
    $("rep-client-sha").className = `hash-code ${shaOk ? "hash-match" : "hash-mismatch"}`;
    $("rep-server-sha").className = `hash-code ${shaOk ? "hash-match" : "hash-mismatch"}`;

    $("rep-sha-match").innerHTML = shaOk
      ? `<span class="pill-status pill-ok">KHỚP 100% (${formatBytes(rep.received_size)})</span>`
      : `<span class="pill-status pill-err">SAI LỆCH TOÀN VẸN${rep.simulated_e2e_tamper ? " (Giả lập sửa đổi cuối)" : ""}</span>`;

    $("rep-md5-crc").textContent = `MD5: ${rep.server_md5}  |  CRC-32: ${rep.server_crc32}`;

    const hmacStatus = rep.hmac_status || "DISABLED";
    if (hmacStatus === "VERIFIED") {
      $("rep-hmac-status").innerHTML = '<span class="pill-status pill-ok">HMAC-SHA256 HỢP LỆ (Đúng khóa bí mật)</span>';
    } else if (hmacStatus === "DISABLED") {
      $("rep-hmac-status").innerHTML = '<span class="badge-muted">Không bật</span>';
    } else {
      $("rep-hmac-status").innerHTML = `<span class="pill-status pill-err">THẤT BẠI (${hmacStatus})</span>`;
    }

    $("report-badge").textContent = `${rep.record_id} • ${rep.elapsed_sec}s`;
  }

  // --- SSE Realtime Stream ---
  function connectSSE() {
    const es = new EventSource("/api/events");

    es.onopen = () => {
      $("sse-status-pill").innerHTML = '<span class="dot dot-ok"></span><span>LIVE</span>';
    };

    es.onerror = () => {
      $("sse-status-pill").innerHTML = '<span class="dot dot-err"></span><span>RECONNECTING</span>';
    };

    es.addEventListener("client_transfer_init", (e) => {
      const ev = JSON.parse(e.data);
      const d = ev.data;
      state.fileSize = d.file_size;
      initChunkMatrix(d.total_chunks);
      $("rep-client-sha").textContent = d.client_sha256;
      $("kpi-session").textContent = `File: ${d.filename}`;
    });

    es.addEventListener("client_handshake_ok", (e) => {
      const d = JSON.parse(e.data).data;
      state.activeSessionId = d.session_id;
      $("kpi-session").textContent = `Phiên #${d.session_id}${d.resumed ? " (RESUMED)" : ""}`;
      if (Array.isArray(d.already_received)) {
        d.already_received.forEach((seq) => {
          setChunkState(seq, "st-resumed", `Chunk #${seq}: Đã có trên Server (Resume bỏ qua)`);
        });
        state.resumedCount = d.already_received.length;
        updateProgressKPI();
      }
    });

    es.addEventListener("chunk_sent", (e) => {
      const d = JSON.parse(e.data).data;
      const cls = d.attempt > 0 ? "st-retry" : "st-sending";
      setChunkState(d.seq_num, cls, `Chunk #${d.seq_num}: Đang gửi (lần ${d.attempt + 1})`);
    });

    es.addEventListener("chunk_corrupted", (e) => {
      const d = JSON.parse(e.data).data;
      state.nackCount += 1;
      setChunkState(
        d.seq_num,
        "st-corrupt",
        `Chunk #${d.seq_num}: LỖI CRC-32! Header=${d.expected_crc} != Server=${d.actual_crc}`
      );
      updateProgressKPI();
    });

    es.addEventListener("chunk_verified", (e) => {
      const d = JSON.parse(e.data).data;
      state.verifiedCount += 1;
      setChunkState(
        d.seq_num,
        "st-verified",
        `Chunk #${d.seq_num}: ACK Hợp lệ (${d.crc32})${d.retransmitted ? " — Đã khôi phục qua ARQ" : ""}`
      );
      updateProgressKPI();
    });

    es.addEventListener("packet", (e) => {
      appendPacketRow(JSON.parse(e.data));
    });

    es.addEventListener("session_completed", (e) => {
      const rep = JSON.parse(e.data).data;
      renderVerificationReport(rep);
    });

    es.addEventListener("client_transfer_done", (e) => {
      const res = JSON.parse(e.data).data;
      setTransferBusy(false);
      $("kpi-speed").textContent = `${Number(res.throughput_mb_s || 0).toFixed(2)} MB/s`;
      $("kpi-rtt").textContent = `RTT TB: ${res.avg_rtt_ms ?? 0} ms`;

      if (res.status === "INTERRUPTED_FOR_RESUME") {
        setVerdict("ĐÃ NGẮT (50%)", "status-warn");
        $("report-badge").textContent = "Sẵn sàng bấm 'Bắt đầu truyền TCP' để Resume!";
      } else if (res.success) {
        setVerdict("TOÀN VẸN 100%", "status-ok");
      } else {
        setVerdict(res.status || "THẤT BẠI", "status-err");
      }

      if (res.server_report && res.server_report.client_sha256) {
        renderVerificationReport(res.server_report);
      }
      refreshStatus();
      loadHistory();
    });

    es.addEventListener("server_config_updated", () => refreshStatus());
  }

  // --- Server Status & Audit History ---
  function updateServerStatusUI(status) {
    $("tcp-status-text").textContent = status.running
      ? `TCP :${status.port}`
      : "TCP STOPPED";
    if (Array.isArray(status.local_ips) && status.local_ips.length) {
      const lanIp = status.local_ips.find((ip) => ip !== "127.0.0.1") || "127.0.0.1";
      $("lan-ip-badge").textContent = `LAN: ${lanIp}:${status.port}`;
    }
    $("server-hmac-badge").textContent = status.hmac_enabled
      ? "Server HMAC: ON"
      : "Server HMAC: OFF";
    $("server-hmac-badge").style.color = status.hmac_enabled ? "#4ade80" : "";
  }

  async function refreshStatus() {
    try {
      const res = await fetch("/api/status");
      const data = await res.json();
      updateServerStatusUI(data);
      if (data.port && !$("target-port").dataset.userEdited) {
        $("target-port").value = data.port;
      }
    } catch (_) {}
  }

  $("target-port").addEventListener("input", () => {
    $("target-port").dataset.userEdited = "1";
  });

  async function loadHistory() {
    try {
      const res = await fetch("/api/history?limit=40");
      const data = await res.json();
      const tbody = $("audit-table-body");
      const records = data.records || [];
      if (!records.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">Chưa có lịch sử truyền tải nào.</td></tr>';
        return;
      }
      tbody.innerHTML = records
        .map((r) => {
          const ok = Boolean(r.verified);
          return `
            <tr>
              <td>${escapeHtml(r.record_id)}</td>
              <td>${escapeHtml(r.filename)}</td>
              <td>${formatBytes(r.file_size)}</td>
              <td>${r.nack_count ?? 0}</td>
              <td title="${escapeHtml(r.server_sha256 || "")}">${escapeHtml((r.server_sha256 || "").slice(0, 16))}…</td>
              <td>${escapeHtml(r.hmac_status || "DISABLED")}</td>
              <td><span class="pill-status ${ok ? "pill-ok" : "pill-err"}">${escapeHtml(r.status)}</span></td>
              <td>
                <div class="audit-actions">
                  <button class="btn-mini" data-action="reverify" data-id="${escapeHtml(r.record_id)}">Kiểm định lại</button>
                  <button class="btn-mini danger" data-action="tamper" data-id="${escapeHtml(r.record_id)}">Phá hoại 1 bit</button>
                  <a class="btn-mini" href="/api/files/download?record_id=${encodeURIComponent(r.record_id)}">Tải về</a>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");

      tbody.querySelectorAll("button[data-action]").forEach((btn) => {
        btn.addEventListener("click", () => handleAuditAction(btn.dataset.action, btn.dataset.id));
      });
    } catch (_) {}
  }

  async function handleAuditAction(action, recordId) {
    const banner = $("reverify-banner");
    banner.classList.remove("hidden", "ok", "err");
    try {
      if (action === "reverify") {
        const res = await fetch("/api/audit/reverify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ record_id: recordId }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Reverify failed");
        if (data.intact) {
          banner.classList.add("ok");
          banner.innerHTML = `<strong>[TOÀN VẸN NGUYÊN BẢN]</strong> File <code>${escapeHtml(data.saved_name)}</code> (${formatBytes(data.current_size)})<br>SHA-256 hiện tại khớp 100% với bản ghi gốc: <code>${data.current_sha256}</code>`;
        } else {
          banner.classList.add("err");
          banner.innerHTML = `<strong>[CẢNH BÁO: PHÁT HIỆN THAY ĐỔI DỮ LIỆU!]</strong> File <code>${escapeHtml(data.saved_name)}</code><br>SHA-256 gốc:&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<code>${data.expected_sha256}</code><br>SHA-256 hiện tại: <code>${data.current_sha256}</code>`;
        }
      } else if (action === "tamper") {
        const res = await fetch("/api/audit/tamper", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ record_id: recordId }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Tamper failed");
        banner.classList.add("err");
        banner.innerHTML = `<strong>[ĐÃ GIẢ LẬP LẬT 1 BIT TRÊN ĐĨA]</strong> File <code>${escapeHtml(data.file)}</code> tại byte offset <code>${data.offset}</code> (${data.original_byte} → ${data.modified_byte}). Hãy bấm <strong>Kiểm định lại</strong> để kiểm chứng SHA-256 phát hiện sai lệch!`;
      }
    } catch (err) {
      banner.classList.add("err");
      banner.textContent = `Lỗi: ${err.message}`;
    }
  }

  // --- Utilities ---
  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Init
  refreshStatus();
  loadHistory();
  connectSSE();
})();
