// AegisSOC console behaviour: tooltips, tabs, sortable/filterable tables, row links, busy buttons.
(() => {
  "use strict";

  // ---- chart tooltips (any element with data-tip='{"t":..., "rows":[[name,color,value]]}') ----
  const tip = document.createElement("div");
  tip.className = "tip";
  document.body.appendChild(tip);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  document.addEventListener("mousemove", (e) => {
    const el = e.target.closest("[data-tip]");
    if (!el) { tip.style.display = "none"; return; }
    let d;
    try { d = JSON.parse(el.dataset.tip); } catch { return; }
    tip.innerHTML = `<div class="t">${esc(d.t)}</div>` + d.rows.map(([n, c, v]) =>
      `<div class="r"><span><i style="background:${esc(c)}"></i>${esc(n)}</span><b>${esc(v)}</b></div>`).join("");
    tip.style.display = "block";
    const x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
    const y = Math.min(e.clientY + 14, window.innerHeight - tip.offsetHeight - 8);
    tip.style.left = x + "px";
    tip.style.top = y + "px";
  });

  // ---- tabs (remembered in the URL hash so links and refresh keep the tab) ----
  document.querySelectorAll("[data-tabs]").forEach((root) => {
    const buttons = root.querySelectorAll(".tabs button");
    const show = (id) => {
      buttons.forEach((b) => b.classList.toggle("on", b.dataset.tab === id));
      root.querySelectorAll(".tab").forEach((t) => t.classList.toggle("on", t.id === "tab-" + id));
    };
    buttons.forEach((b) => b.addEventListener("click", () => { show(b.dataset.tab); history.replaceState(null, "", "#" + b.dataset.tab); }));
    const initial = location.hash.slice(1);
    show([...buttons].some((b) => b.dataset.tab === initial) ? initial : buttons[0].dataset.tab);
  });

  // ---- sortable tables: <th data-sort="num|text"> ----
  document.querySelectorAll("table").forEach((table) => {
    table.querySelectorAll("th[data-sort]").forEach((th, _, all) => {
      th.addEventListener("click", () => {
        const idx = [...th.parentNode.children].indexOf(th);
        const asc = !th.classList.contains("asc");
        all.forEach((h) => h.classList.remove("asc", "desc"));
        th.classList.add(asc ? "asc" : "desc");
        const body = table.tBodies[0];
        const key = (tr) => {
          const cell = tr.children[idx];
          const v = cell.dataset.v ?? cell.textContent.trim();
          return th.dataset.sort === "num" ? parseFloat(v) || 0 : v.toLowerCase();
        };
        [...body.rows].sort((a, b) => (key(a) > key(b) ? 1 : key(a) < key(b) ? -1 : 0) * (asc ? 1 : -1))
          .forEach((r) => body.appendChild(r));
      });
    });
  });

  // ---- instant table filter: <input data-filter="#tableId"> ----
  document.querySelectorAll("input[data-filter]").forEach((input) => {
    const table = document.querySelector(input.dataset.filter);
    const count = document.querySelector(input.dataset.count || "#none");
    input.addEventListener("input", () => {
      const q = input.value.toLowerCase();
      let shown = 0;
      [...table.tBodies[0].rows].forEach((r) => {
        const hit = r.textContent.toLowerCase().includes(q);
        r.style.display = hit ? "" : "none";
        shown += hit;
      });
      if (count) count.textContent = shown;
    });
  });

  // ---- whole-row links: <tr data-href="/case/1"> (ignore clicks on real links/buttons) ----
  document.addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-href]");
    if (tr && !e.target.closest("a,button,input,select,summary")) location.href = tr.dataset.href;
  });

  // ---- busy state + optional confirm for forms: <form data-busy="Running..." data-confirm="..."> ----
  document.querySelectorAll("form[data-busy]").forEach((f) => {
    f.addEventListener("submit", (e) => {
      if (f.dataset.confirm && !confirm(f.dataset.confirm)) { e.preventDefault(); return; }
      const b = f.querySelector("button[type=submit],button:not([type])");
      if (b) { b.disabled = true; b.textContent = f.dataset.busy; }
    });
  });

  // ---- "/" focuses global search, like most enterprise consoles ----
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
      e.preventDefault();
      document.querySelector("#global-search")?.focus();
    }
  });
})();
