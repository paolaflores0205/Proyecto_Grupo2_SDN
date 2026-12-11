/* Filtros en vivo, paginación local y actualización en tiempo real para la Consola DTI
 * (CSP estricto: script-src 'self'; connect-src 'self'; cero innerHTML). */
(function () {
  "use strict";

  function norm(s) {
    return (s || "")
      .toString()
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "");
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function bindTableFilter(config) {
    var table = document.getElementById(config.tableId);
    if (!table || !table.tBodies.length) return null;
    var tbody = table.tBodies[0];
    var rows = Array.prototype.slice.call(tbody.querySelectorAll("tr[data-row='1']"));
    var search = config.searchId ? document.getElementById(config.searchId) : null;
    var selects = (config.selects || [])
      .map(function (s) {
        return { el: document.getElementById(s.id), attr: s.attr };
      })
      .filter(function (s) {
        return Boolean(s.el);
      });
    var counter = config.countId ? document.getElementById(config.countId) : null;

    var pageSize = config.pageSize || 8;
    var currentPage = 1;
    var matchedRows = rows.slice();

    var scrollWrap = table.parentElement;
    var pager = document.createElement("div");
    pager.className = "pager";

    var info = document.createElement("span");
    info.className = "pager-info";

    var controls = document.createElement("div");
    controls.className = "pager-controls";

    var sizeSel = document.createElement("select");
    sizeSel.setAttribute("aria-label", "Filas por página");
    [8, 15, 25, 50].forEach(function (n) {
      var opt = document.createElement("option");
      opt.value = String(n);
      opt.textContent = n + " por pág.";
      if (n === pageSize) opt.selected = true;
      sizeSel.appendChild(opt);
    });

    var prevBtn = document.createElement("button");
    prevBtn.type = "button";
    prevBtn.className = "secondary";
    prevBtn.textContent = "« Anterior";

    var nextBtn = document.createElement("button");
    nextBtn.type = "button";
    nextBtn.className = "secondary";
    nextBtn.textContent = "Siguiente »";

    controls.appendChild(sizeSel);
    controls.appendChild(prevBtn);
    controls.appendChild(nextBtn);
    pager.appendChild(info);
    pager.appendChild(controls);
    if (scrollWrap && scrollWrap.parentNode) {
      scrollWrap.parentNode.insertBefore(pager, scrollWrap.nextSibling);
    }

    function renderPage() {
      var total = matchedRows.length;
      var totalPages = Math.max(1, Math.ceil(total / pageSize));
      if (currentPage > totalPages) currentPage = totalPages;
      if (currentPage < 1) currentPage = 1;

      var start = (currentPage - 1) * pageSize;
      var end = start + pageSize;

      rows.forEach(function (tr) {
        tr.classList.add("is-hidden");
      });
      matchedRows.slice(start, end).forEach(function (tr) {
        tr.classList.remove("is-hidden");
      });

      if (counter) {
        counter.textContent = total + " coincidencia" + (total === 1 ? "" : "s") + " (de " + rows.length + ")";
      }
      if (total === 0) {
        info.textContent = "Sin resultados para el filtro actual";
      } else {
        info.textContent =
          "Página " + currentPage + " de " + totalPages +
          " · Mostrando " + (start + 1) + "–" + Math.min(end, total) + " de " + total;
      }
      prevBtn.disabled = currentPage <= 1;
      nextBtn.disabled = currentPage >= totalPages;
      pager.classList.toggle("is-hidden", rows.length === 0);
    }

    function applyFilter(preservePage) {
      var q = search ? norm(search.value.trim()) : "";
      matchedRows = rows.filter(function (tr) {
        var textMatch = !q || norm(tr.getAttribute("data-search") || tr.textContent).indexOf(q) !== -1;
        var selMatch = selects.every(function (s) {
          var want = norm(s.el.value);
          if (!want || want === "all") return true;
          var got = norm(tr.getAttribute(s.attr));
          return got === want || got.indexOf(want) !== -1;
        });
        return textMatch && selMatch;
      });
      if (!preservePage) currentPage = 1;
      renderPage();
    }

    prevBtn.addEventListener("click", function () {
      if (currentPage > 1) {
        currentPage -= 1;
        renderPage();
      }
    });
    nextBtn.addEventListener("click", function () {
      var totalPages = Math.max(1, Math.ceil(matchedRows.length / pageSize));
      if (currentPage < totalPages) {
        currentPage += 1;
        renderPage();
      }
    });
    sizeSel.addEventListener("change", function () {
      pageSize = parseInt(sizeSel.value, 10) || 8;
      currentPage = 1;
      renderPage();
    });

    if (search) search.addEventListener("input", function () { applyFilter(false); });
    selects.forEach(function (s) {
      s.el.addEventListener("change", function () { applyFilter(false); });
    });
    var clearBtn = config.clearId ? document.getElementById(config.clearId) : null;
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        if (search) search.value = "";
        selects.forEach(function (s) {
          s.el.value = "all";
        });
        applyFilter(false);
      });
    }
    applyFilter(false);

    return {
      replaceBody: function (newNodes) {
        while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
        newNodes.forEach(function (node) {
          tbody.appendChild(node);
        });
        rows = Array.prototype.slice.call(tbody.querySelectorAll("tr[data-row='1']"));
        applyFilter(true);
      },
    };
  }

  function buildSessionRows(sessions, csrfToken, revokeUrl) {
    if (!sessions || !sessions.length) {
      var emptyTr = document.createElement("tr");
      var emptyTd = el("td", null, "No hay sesiones activas en este momento.");
      emptyTd.colSpan = 5;
      emptyTr.appendChild(emptyTd);
      return [emptyTr];
    }
    return sessions.map(function (s) {
      var tr = document.createElement("tr");
      tr.setAttribute("data-row", "1");
      tr.setAttribute(
        "data-search",
        [s.username, s.terminal_ip, s.session_state, s.enforcement_state].join(" ")
      );

      var tdUser = document.createElement("td");
      tdUser.appendChild(el("strong", null, s.username));

      var tdIp = document.createElement("td");
      tdIp.appendChild(el("code", null, s.terminal_ip));

      var tdExp = el("td", null, s.expires_at);

      var tdState = document.createElement("td");
      tdState.appendChild(el("span", "badge badge-ok", s.session_state));
      tdState.appendChild(document.createTextNode(" "));
      tdState.appendChild(el("span", "badge badge-info", s.enforcement_state));

      var tdAct = document.createElement("td");
      var form = document.createElement("form");
      form.method = "post";
      form.action = revokeUrl;
      var iCsrf = document.createElement("input");
      iCsrf.type = "hidden";
      iCsrf.name = "csrf";
      iCsrf.value = csrfToken;
      var iSid = document.createElement("input");
      iSid.type = "hidden";
      iSid.name = "session_id";
      iSid.value = s.session_id;
      var btn = el("button", "danger", "Revocar solo esta sesión");
      btn.type = "submit";
      form.appendChild(iCsrf);
      form.appendChild(iSid);
      form.appendChild(btn);
      tdAct.appendChild(form);

      tr.appendChild(tdUser);
      tr.appendChild(tdIp);
      tr.appendChild(tdExp);
      tr.appendChild(tdState);
      tr.appendChild(tdAct);
      return tr;
    });
  }

  function buildEventRows(events) {
    if (!events || !events.length) {
      var emptyTr = document.createElement("tr");
      var emptyTd = el("td", null, "Sin eventos DTI registrados.");
      emptyTd.colSpan = 4;
      emptyTr.appendChild(emptyTd);
      return [emptyTr];
    }
    return events.map(function (e) {
      var tr = document.createElement("tr");
      tr.setAttribute("data-row", "1");
      tr.setAttribute("data-action", e.action || "");
      tr.setAttribute(
        "data-search",
        [e.occurred_at, e.actor, e.action, e.target, e.before_json || "", e.after_json || ""].join(" ")
      );

      var tdTime = el("td", null, e.occurred_at);
      var tdActor = document.createElement("td");
      tdActor.appendChild(el("strong", null, e.actor));

      var tdAct = document.createElement("td");
      tdAct.appendChild(el("code", null, e.action));
      tdAct.appendChild(document.createTextNode(" · " + (e.target || "")));

      var tdDet = document.createElement("td");
      tdDet.appendChild(el("code", null, e.before_json || "—"));
      tdDet.appendChild(document.createTextNode(" → "));
      tdDet.appendChild(el("code", null, e.after_json || "—"));

      tr.appendChild(tdTime);
      tr.appendChild(tdActor);
      tr.appendChild(tdAct);
      tr.appendChild(tdDet);
      return tr;
    });
  }

  function buildAuthRows(authList) {
    if (!authList || !authList.length) {
      var emptyTr = document.createElement("tr");
      var emptyTd = el("td", null, "Sin ingresos registrados.");
      emptyTd.colSpan = 4;
      emptyTr.appendChild(emptyTd);
      return [emptyTr];
    }
    return authList.map(function (a) {
      var outcome = a.outcome || "";
      var tr = document.createElement("tr");
      tr.setAttribute("data-row", "1");
      tr.setAttribute("data-outcome", outcome);
      tr.setAttribute(
        "data-search",
        [a.occurred_at, a.username, a.terminal_ip, outcome].join(" ")
      );

      var tdTime = el("td", null, a.occurred_at);
      var tdUser = document.createElement("td");
      tdUser.appendChild(el("strong", null, a.username));
      var tdIp = document.createElement("td");
      tdIp.appendChild(el("code", null, a.terminal_ip));
      var tdOut = document.createElement("td");
      var badgeCls = "badge badge-info";
      if (outcome.indexOf("valid") !== -1 && outcome.indexOf("invalid") === -1) {
        badgeCls = "badge badge-ok";
      } else if (outcome.indexOf("invalid") !== -1 || outcome.indexOf("failed") !== -1) {
        badgeCls = "badge badge-deny";
      }
      tdOut.appendChild(el("span", badgeCls, outcome));

      tr.appendChild(tdTime);
      tr.appendChild(tdUser);
      tr.appendChild(tdIp);
      tr.appendChild(tdOut);
      return tr;
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var ctrlSessions = bindTableFilter({
      tableId: "tbl-sessions",
      searchId: "f-sessions-q",
      clearId: "f-sessions-clear",
      countId: "f-sessions-count",
      pageSize: 8,
    });
    bindTableFilter({
      tableId: "tbl-policies",
      searchId: "f-policies-q",
      selects: [
        { id: "f-policies-role", attr: "data-role" },
        { id: "f-policies-state", attr: "data-state" },
      ],
      clearId: "f-policies-clear",
      countId: "f-policies-count",
      pageSize: 8,
    });
    bindTableFilter({
      tableId: "tbl-users",
      searchId: "f-users-q",
      selects: [
        { id: "f-users-role", attr: "data-role" },
        { id: "f-users-active", attr: "data-active" },
      ],
      clearId: "f-users-clear",
      countId: "f-users-count",
      pageSize: 8,
    });
    var ctrlEvents = bindTableFilter({
      tableId: "tbl-events",
      searchId: "f-events-q",
      selects: [{ id: "f-events-action", attr: "data-action" }],
      clearId: "f-events-clear",
      countId: "f-events-count",
      pageSize: 8,
    });
    var ctrlAuth = bindTableFilter({
      tableId: "tbl-auth",
      searchId: "f-auth-q",
      selects: [{ id: "f-auth-outcome", attr: "data-outcome" }],
      clearId: "f-auth-clear",
      countId: "f-auth-count",
      pageSize: 8,
    });

    // --- Polling ligero en tiempo real ---
    var livePill = document.getElementById("live-status");
    var liveLabel = document.getElementById("live-label");
    var liveToggle = document.getElementById("live-toggle");
    var kpiSessions = document.getElementById("kpi-sessions");
    var kpiEvents = document.getElementById("kpi-events-total");
    var tabSessCount = document.getElementById("tab-sessions-count");
    if (!livePill || !liveLabel || !liveToggle) return;

    var paused = false;
    var inFlight = false;
    var lastDigest = "";

    function setLiveState(mode, text) {
      livePill.classList.remove("is-paused", "is-error");
      if (mode === "paused") livePill.classList.add("is-paused");
      if (mode === "error") livePill.classList.add("is-error");
      liveLabel.textContent = text;
    }



    var r4History = { h5: [], h4: [] };
    var r4MaxPts = 120;
    var r4ChartSrv = "h5";
    var r4ChartMode = "mbps";
    var r4AllEvents = [];
    var r4Page = 1;
    var r4PageSize = 6;

    var elSrv = document.getElementById("r4-chart-srv");
    var elModeMbps = document.getElementById("r4-mode-mbps");
    var elModePps = document.getElementById("r4-mode-pps");
    var elPsize = document.getElementById("r4-ev-psize");
    var elPrev = document.getElementById("r4-ev-prev");
    var elNext = document.getElementById("r4-ev-next");
    var elInfo = document.getElementById("r4-ev-info");

    function renderR4EventsPage() {
      var tEv = document.querySelector("#tbl-r4-events tbody");
      if (!tEv) return;
      while (tEv.firstChild) tEv.removeChild(tEv.firstChild);
      var total = r4AllEvents.length;
      var totalPages = Math.max(1, Math.ceil(total / r4PageSize));
      if (r4Page > totalPages) r4Page = totalPages;
      if (r4Page < 1) r4Page = 1;
      if (elInfo) elInfo.textContent = "Página " + r4Page + " de " + totalPages + " (" + total + " eventos)";
      if (elPrev) elPrev.disabled = (r4Page <= 1);
      if (elNext) elNext.disabled = (r4Page >= totalPages);
      if (!total) {
        var tr1 = document.createElement("tr");
        var td1 = document.createElement("td");
        td1.colSpan = 6;
        td1.textContent = "Sin eventos R4 registrados.";
        tr1.appendChild(td1);
        tEv.appendChild(tr1);
        return;
      }
      var start = (r4Page - 1) * r4PageSize;
      var slice = r4AllEvents.slice(start, start + r4PageSize);
      slice.forEach(function (e) {
        var tr = document.createElement("tr");
        var c1 = document.createElement("td"); c1.textContent = e.ts_utc || "—"; tr.appendChild(c1);
        var c2 = document.createElement("td"); var sp = document.createElement("span");
        var evn = String(e.event || "");
        sp.className = "badge " + ((evn === "mitigate" || evn === "escalate" || evn === "mitigate_l7") ? "badge-deny" : (evn === "meter" ? "badge-info" : "badge-ok"));
        sp.textContent = evn; c2.appendChild(sp); tr.appendChild(c2);
        var c3 = document.createElement("td"); c3.textContent = (e.client || "—") + " → " + (e.server || "—"); tr.appendChild(c3);
        var c4 = document.createElement("td"); c4.textContent = (e.attack_family || e.profile || e.reason || "—") + (e.ids_signature ? " · " + e.ids_signature : ""); tr.appendChild(c4);
        var c5 = document.createElement("td"); c5.textContent = e.risk_score !== undefined && e.risk_score !== null ? String(e.risk_score) : "—"; tr.appendChild(c5);
        var c6 = document.createElement("td"); c6.textContent = e.apply_s !== undefined && e.apply_s !== null ? String(e.apply_s) + " s" : "—"; tr.appendChild(c6);
        tEv.appendChild(tr);
      });
    }

    function drawR4Chart() {
      var canvas = document.getElementById("r4-live-canvas");
      if (!canvas || !canvas.getContext) return;
      var ctx = canvas.getContext("2d");
      var w = canvas.width, h = canvas.height;
      ctx.clearRect(0, 0, w, h);

      var pts = r4History[r4ChartSrv] || [];
      var padL = 54, padR = 16, padT = 16, padB = 26;
      var plotW = w - padL - padR, plotH = h - padT - padB;
      var isMbps = (r4ChartMode === "mbps");
      var hardCap = isMbps ? 16.0 : 1500.0;
      var maxVal = isMbps ? 20.0 : 2000.0;
      pts.forEach(function (p) {
        var v = isMbps ? p.mbps : p.pps;
        if (v > maxVal * 0.92) maxVal = Math.ceil((v * 1.15) / (isMbps ? 5 : 500)) * (isMbps ? 5 : 500);
      });

      ctx.strokeStyle = "#e2e8f0";
      ctx.lineWidth = 1;
      ctx.fillStyle = "#64748b";
      ctx.font = "11px Consolas, monospace";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      for (var i = 0; i <= 4; i++) {
        var val = (maxVal / 4) * i;
        var y = padT + plotH - (val / maxVal) * plotH;
        ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
        ctx.fillText(isMbps ? val.toFixed(0) + "M" : String(Math.round(val)), padL - 6, y);
      }

      var yCap = padT + plotH - (hardCap / maxVal) * plotH;
      ctx.save();
      ctx.strokeStyle = "#dc2626";
      ctx.setLineDash([6, 4]);
      ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.moveTo(padL, yCap); ctx.lineTo(w - padR, yCap); ctx.stroke();
      ctx.restore();

      if (!pts.length) {
        ctx.fillStyle = "#94a3b8";
        ctx.textAlign = "center";
        ctx.fillText("Recolectando telemetría en vivo...", padL + plotW / 2, padT + plotH / 2);
        return;
      }

      function xAt(idx) {
        if (pts.length <= 1) return padL + plotW;
        return padL + (idx / (r4MaxPts - 1)) * plotW + ((r4MaxPts - pts.length) / (r4MaxPts - 1)) * plotW;
      }

      if (isMbps) {
        ctx.save();
        ctx.strokeStyle = "#f59e0b";
        ctx.setLineDash([4, 3]);
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        pts.forEach(function (p, idx) {
          var x = xAt(idx);
          var y = padT + plotH - (Math.min(maxVal, p.thr) / maxVal) * plotH;
          if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.stroke();
        ctx.restore();
      }

      ctx.save();
      ctx.beginPath();
      pts.forEach(function (p, idx) {
        var x = xAt(idx);
        var v = isMbps ? p.mbps : p.pps;
        var y = padT + plotH - (Math.min(maxVal, v) / maxVal) * plotH;
        if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.lineTo(xAt(pts.length - 1), padT + plotH);
      ctx.lineTo(xAt(0), padT + plotH);
      ctx.closePath();
      ctx.fillStyle = "rgba(37, 99, 235, 0.13)";
      ctx.fill();
      ctx.restore();

      ctx.strokeStyle = "#2563eb";
      ctx.lineWidth = 2.2;
      ctx.beginPath();
      pts.forEach(function (p, idx) {
        var x = xAt(idx);
        var v = isMbps ? p.mbps : p.pps;
        var y = padT + plotH - (Math.min(maxVal, v) / maxVal) * plotH;
        if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();

      var last = pts[pts.length - 1];
      var lx = xAt(pts.length - 1);
      var ly = padT + plotH - (Math.min(maxVal, isMbps ? last.mbps : last.pps) / maxVal) * plotH;
      ctx.fillStyle = last.score >= 75 ? "#dc2626" : (last.score >= 40 ? "#f59e0b" : "#2563eb");
      ctx.beginPath(); ctx.arc(lx, ly, 4, 0, Math.PI * 2); ctx.fill();

      ctx.fillStyle = "#64748b";
      ctx.textAlign = "center";
      ctx.fillText(pts[0].ts, xAt(0), h - 10);
      if (pts.length > 1) ctx.fillText(last.ts, lx - 14, h - 10);
    }

    function updateR4TelemetryTick(r4) {
      if (!r4 || !r4.servers) return;
      var tsShort = String(r4.ts_utc || "").slice(11, 19) || new Date().toISOString().slice(11, 19);
      ["h5", "h4"].forEach(function (sname) {
        if (r4.history && Array.isArray(r4.history[sname]) && r4.history[sname].length) {
          r4History[sname] = r4.history[sname].map(function (p) {
            return {
              ts: String(p.ts || tsShort),
              mbps: Number(p.mbps || 0),
              pps: Number(p.pps || 0),
              bpp: Number(p.bpp || 0),
              thr: Number(p.thr || 6.0),
              score: Number(p.score || 0),
            };
          });
          return;
        }
        var s = r4.servers[sname];
        if (!s) return;
        var arr = r4History[sname];
        arr.push({
          ts: tsShort,
          mbps: Number(s.tx_mbps || 0),
          pps: Number(s.tx_pps || 0),
          bpp: Number(s.bytes_per_pkt || 0),
          thr: Number(s.ewma_dyn_mbps_thr || 6.0),
          score: Number(s.risk_score || 0),
        });
        if (arr.length > r4MaxPts) arr.shift();
      });
      var cur = r4.servers[r4ChartSrv];
      if (cur) {
        var eTx = document.getElementById("r4-st-tx");
        var ePps = document.getElementById("r4-st-pps");
        var eBpp = document.getElementById("r4-st-bpp");
        var eThr = document.getElementById("r4-st-thr");
        var eSc = document.getElementById("r4-st-score");
        if (eTx) eTx.textContent = "tx: " + Number(cur.tx_mbps || 0).toFixed(2) + " Mb/s";
        if (ePps) ePps.textContent = "pps: " + Math.round(Number(cur.tx_pps || 0));
        if (eBpp) eBpp.textContent = "BPP: " + Math.round(Number(cur.bytes_per_pkt || 0)) + " B";
        if (eThr) eThr.textContent = "EWMA thr: " + Number(cur.ewma_dyn_mbps_thr || 6).toFixed(1) + " Mb/s";
        if (eSc) eSc.textContent = "Score: " + Number(cur.risk_score || 0) + "/100";
      }
      drawR4Chart();
    }

    if (elSrv) elSrv.addEventListener("change", function () { r4ChartSrv = elSrv.value; drawR4Chart(); });
    if (elModeMbps) elModeMbps.addEventListener("click", function () {
      r4ChartMode = "mbps"; elModeMbps.classList.add("is-active"); if (elModePps) elModePps.classList.remove("is-active"); drawR4Chart();
    });
    if (elModePps) elModePps.addEventListener("click", function () {
      r4ChartMode = "pps"; elModePps.classList.add("is-active"); if (elModeMbps) elModeMbps.classList.remove("is-active"); drawR4Chart();
    });
    if (elPsize) elPsize.addEventListener("change", function () { r4PageSize = parseInt(elPsize.value, 10) || 6; r4Page = 1; renderR4EventsPage(); });
    if (elPrev) elPrev.addEventListener("click", function () { if (r4Page > 1) { r4Page--; renderR4EventsPage(); } });
    if (elNext) elNext.addEventListener("click", function () { r4Page++; renderR4EventsPage(); });

    function renderR4Live(r4) {
      var tAct = document.querySelector("#tbl-r4-active tbody");
      var tEv = document.querySelector("#tbl-r4-events tbody");
      if (!r4) return;
      if (tAct) {
        while (tAct.firstChild) tAct.removeChild(tAct.firstChild);
        var drops = r4.active_drops || [];
        if (!drops.length) {
          var tr0 = document.createElement("tr");
          var td0 = document.createElement("td");
          td0.colSpan = 7;
          td0.textContent = "Sin mitigaciones R4 activas en este momento.";
          tr0.appendChild(td0);
          tAct.appendChild(tr0);
        } else {
          drops.forEach(function (d) {
            var tr = document.createElement("tr");
            var c1 = document.createElement("td"); var code1 = document.createElement("code"); code1.textContent = d.rule_name || ""; c1.appendChild(code1); tr.appendChild(c1);
            var c2 = document.createElement("td"); var sp = document.createElement("span"); sp.className = "badge " + (d.mitigation_type === "drop" ? "badge-deny" : "badge-info"); sp.textContent = String(d.mitigation_type || "drop").toUpperCase(); c2.appendChild(sp); tr.appendChild(c2);
            var c3 = document.createElement("td"); c3.textContent = (d.client || "") + " (" + (d.client_role || "sin rol") + ")"; tr.appendChild(c3);
            var c4 = document.createElement("td"); c4.textContent = d.server || ""; tr.appendChild(c4);
            var c5 = document.createElement("td"); c5.textContent = (d.attack_family || "volumetric") + (d.ids_signature ? " · " + d.ids_signature : ""); tr.appendChild(c5);
            var c6 = document.createElement("td"); c6.textContent = String(d.risk_score || 0) + "/100"; tr.appendChild(c6);
            var c7 = document.createElement("td"); c7.textContent = String(d.remaining_s || 0) + " s"; tr.appendChild(c7);
            tAct.appendChild(tr);
          });
        }
      }
      r4AllEvents = r4.recent_events || [];
      renderR4EventsPage();
    }

    function pollLive() {
      if (paused || inFlight || document.hidden) return;
      inFlight = true;
      fetch("/api/live", { credentials: "same-origin", cache: "no-store" })
        .then(function (resp) {
          if (resp.status === 401 || resp.status === 403) {
            window.location.href = "/";
            return null;
          }
          if (!resp.ok) throw new Error("HTTP " + resp.status);
          return resp.json();
        })
        .then(function (data) {
          if (!data) return;
          var digest = JSON.stringify([data.sessions, data.events, data.auth, data.r4]);
          if (digest !== lastDigest) {
            lastDigest = digest;
            if (ctrlSessions) {
              ctrlSessions.replaceBody(
                buildSessionRows(data.sessions, data.csrf, data.revoke_url || "/revoke")
              );
            }
            if (ctrlEvents) ctrlEvents.replaceBody(buildEventRows(data.events));
            if (ctrlAuth) ctrlAuth.replaceBody(buildAuthRows(data.auth));
            renderR4Live(data.r4);
            if (kpiSessions) kpiSessions.textContent = String((data.sessions || []).length);
            if (tabSessCount) tabSessCount.textContent = String((data.sessions || []).length);
            if (kpiEvents) {
              kpiEvents.textContent = String((data.events || []).length + (data.auth || []).length);
            }
          }
          updateR4TelemetryTick(data.r4);
          setLiveState("live", "En vivo · " + (data.server_time || ""));
        })
        .catch(function () {
          setLiveState("error", "Sin conexión · reintentando");
        })
        .finally(function () {
          inFlight = false;
        });
    }

    liveToggle.addEventListener("click", function () {
      paused = !paused;
      liveToggle.textContent = paused ? "Reanudar" : "Pausar";
      if (paused) {
        setLiveState("paused", "En pausa");
      } else {
        setLiveState("live", "Actualizando...");
        pollLive();
      }
    });

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden && !paused) pollLive();
    });

    pollLive();
    window.setInterval(pollLive, 2500);
  });
})();
