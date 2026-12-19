/* NetGit v5.2.7 Desktop Client (100% local offline JS wired to pywebview js_api) */
(() => {
  'use strict';

  const NAV_STRUCTURE = [
    {
      group: 'DIAGNOSTICS',
      items: [
        { id: 'dashboard', label: 'Dashboard' },
        { id: 'scan', label: 'Full 360° Scan', badgeKey: 'scanCount' },
        { id: 'topology', label: 'Topology' },
        { id: 'watch', label: 'Watch Mode' },
        { id: 'compare', label: 'Compare PCs' },
      ],
    },
    {
      group: 'ASSISTANT',
      items: [
        { id: 'assistant', label: 'AI Assistant', badgeKey: 'aiMode' },
      ],
    },
    {
      group: 'TOOLS',
      items: [
        { id: 'nmap', label: 'Nmap Scanner' },
        { id: 'wireshark', label: 'Wireshark / TShark' },
        { id: 'connectors', label: 'API Connectors' },
        { id: 'endpoint', label: 'Endpoint Security', badgeKey: 'epChecks' },
      ],
    },
    {
      group: 'REPORTS',
      items: [
        { id: 'export', label: 'Export & Reports' },
      ],
    },
  ];

  const RING_CIRC = 2 * Math.PI * 27;

  const I18N = {
    en: {
      sidebarGreeting: 'Hi, I am your AI assistant.',
      runFullScan: 'Run Full 360° Scan',
      refresh: 'Refresh',
      refreshTitle: 'Refresh from the start?',
      refreshYes: 'Yes, Refresh',
      refreshCancel: 'Cancel',
      dashTitle: 'Dashboard',
      dashSub: 'Read-only Layer 1–7 telemetry, interface status, and diagnostic summary.',
      dashModTitle: 'Scan Modules & IT Support Diagnostics',
      dashModSub: 'All 4 categories (11 modules) are visible and ready — tick checks directly or prepare an IT Support ticket.',
      dashRunSelected: 'Run Selected Modules',
      prepTicket: 'Prepare IT Support Ticket',
      scanTitle: 'Full 360° Scan',
      topoTitle: 'Topology',
      aiTitle: 'AI Assistant',
      aiSub: 'Answers from your latest scan & built-in networking KB. Offline by default.',
      aiPlaceholder: 'Ask about your scan, latency, DNS, topology, or IT ticket…',
      aiThinking: 'Analyzing live host context & diagnostics',
      send: 'Send',
      nav: {
        dashboard: 'Dashboard', scan: 'Full 360° Scan', topology: 'Topology', watch: 'Watch Mode',
        compare: 'Compare PCs', assistant: 'AI Assistant', nmap: 'Nmap Scanner',
        wireshark: 'Wireshark / TShark', connectors: 'API Connectors', endpoint: 'Endpoint Security', export: 'Export & Reports',
      },
    },
    ml: {
      sidebarGreeting: 'ഹായ്, ഞാൻ നിങ്ങളുടെ AI അസിസ്റ്റന്റാണ്.',
      runFullScan: '360° സ്കാൻ പ്രവർത്തിപ്പിക്കുക',
      refresh: 'പുതുക്കുക',
      refreshTitle: 'ആദ്യം മുതൽ പുതുക്കണോ?',
      refreshYes: 'അതെ, പുതുക്കുക',
      refreshCancel: 'റദ്ദാക്കുക',
      dashTitle: 'ഡാഷ്ബോർഡ്',
      dashSub: 'സിസ്റ്റം ക്രമീകരണങ്ങളിൽ മാറ്റം വരുത്താതെ പൂർണ്ണ നെറ്റ്‌വർക്ക് പരിശോധന.',
      dashModTitle: 'സ്കാൻ മൊഡ്യൂളുകളും IT സപ്പോർട്ട് പരിശോധനകളും',
      dashModSub: 'എല്ലാ 4 വിഭാഗങ്ങളും (11 മൊഡ്യൂളുകൾ) ഉടനടി ലഭ്യമാണ് — പരിശോധനകൾ തിരഞ്ഞെടുക്കാം അല്ലെങ്കിൽ IT ടിക്കറ്റ് തയ്യാറാക്കാം.',
      dashRunSelected: 'തിരഞ്ഞെടുത്തവ സ്കാൻ ചെയ്യുക',
      prepTicket: 'IT സപ്പോർട്ട് ടിക്കറ്റ് തയ്യാറാക്കുക',
      scanTitle: 'പൂർണ്ണ 360° സ്കാൻ',
      topoTitle: 'നെറ്റ്‌വർക്ക് ടോപോളജി',
      aiTitle: 'AI അസിസ്റ്റന്റ്',
      aiSub: 'സ്കാൻ വിവരങ്ങളും ലോക്കൽ നോളജ് ബേസും ഉപയോഗിച്ച് ഓഫ്‌ലൈനിൽ മറുപടി നൽകുന്നു.',
      aiPlaceholder: 'സ്കാൻ, വേഗത, DNS, ടോപോളജി, അല്ലെങ്കിൽ IT ടിക്കറ്റ് കുറിച്ച് ചോദിക്കൂ…',
      aiThinking: 'ഹോസ്റ്റ് വിവരങ്ങളും സ്കാൻ ഫലങ്ങളും പരിശോധിക്കുന്നു',
      send: 'അയയ്ക്കുക',
      nav: {
        dashboard: 'ഡാഷ്ബോർഡ്', scan: 'പൂർണ്ണ 360° സ്കാൻ', topology: 'ടോപോളജി', watch: 'വാച്ച് മോഡ്',
        compare: 'PC താരതമ്യം', assistant: 'AI അസിസ്റ്റന്റ്', nmap: 'Nmap സ്കാനർ',
        wireshark: 'Wireshark / TShark', connectors: 'API കണക്ടറുകൾ', endpoint: 'എൻഡ്പോയിന്റ് സുരക്ഷ', export: 'റിപ്പോർട്ടുകൾ',
      },
    },
  };

  function tr(key) {
    const pack = I18N[state.lang] || I18N.en;
    return pack[key] ?? I18N.en[key] ?? '';
  }

  function applyLanguage(lang, persist = true) {
    const code = String(lang || 'en').toLowerCase().startsWith('ml') ? 'ml' : 'en';
    state.lang = code;
    if (persist) {
      try { localStorage.setItem('netgit.lang', code); } catch (_e) {}
    }
    document.querySelectorAll('.lang-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.lang === code);
    });
    const botGreeting = document.querySelector('.sidebar-bot-text');
    if (botGreeting) botGreeting.textContent = tr('sidebarGreeting');
    const scanBtnSpan = $('topbar-scan-btn')?.querySelector('span');
    if (scanBtnSpan) scanBtnSpan.textContent = tr('runFullScan');
    const refBtnSpan = $('topbar-refresh-btn')?.querySelector('span');
    if (refBtnSpan) refBtnSpan.textContent = tr('refresh');
    if ($('refresh-confirm-title')) $('refresh-confirm-title').textContent = tr('refreshTitle');
    if ($('refresh-confirm-yes')) $('refresh-confirm-yes').textContent = tr('refreshYes');
    if ($('refresh-confirm-cancel')) $('refresh-confirm-cancel').textContent = tr('refreshCancel');
    const dTitle = document.querySelector('#view-dashboard .page-title');
    if (dTitle) dTitle.textContent = tr('dashTitle');
    const dSub = document.querySelector('#view-dashboard .page-subtitle');
    if (dSub) dSub.textContent = tr('dashSub');
    if ($('dash-mod-title')) $('dash-mod-title').textContent = tr('dashModTitle');
    if ($('dash-mod-subtitle')) $('dash-mod-subtitle').textContent = tr('dashModSub');
    if ($('dash-run-selected-btn')) $('dash-run-selected-btn').textContent = tr('dashRunSelected');
    if ($('dash-ticket-btn')) $('dash-ticket-btn').textContent = tr('prepTicket');
    if ($('scan-ticket-btn')) $('scan-ticket-btn').textContent = tr('prepTicket');
    const sTitle = document.querySelector('#view-scan .page-title');
    if (sTitle) sTitle.textContent = tr('scanTitle');
    const tTitle = document.querySelector('#view-topology .page-title');
    if (tTitle) tTitle.textContent = tr('topoTitle');
    const aTitle = document.querySelector('#view-assistant .page-title');
    if (aTitle) aTitle.textContent = tr('aiTitle');
    const aSub = document.querySelector('#view-assistant .page-subtitle');
    if (aSub) aSub.textContent = tr('aiSub');
    if ($('ai-input')) $('ai-input').placeholder = tr('aiPlaceholder');
    if ($('ai-send-btn')) $('ai-send-btn').textContent = tr('send');
    renderNavigation();
    renderAiPrompts();
    if (api() && typeof api().set_language === 'function') {
      api().set_language(code).catch(() => {});
    }
  }

  const state = {
    app: null,
    snapshot: null,
    lastTopology: null,
    lang: 'en',
    currentView: 'dashboard',
    selectedModules: new Set(),
    scanning: false,
    scanFilter: 'all',
    scanAutoTopo: true,
    scanIncludeRemediation: true,
    searchQuery: '',
    watchRunning: false,
    watchFilter: 'all',
    watchEvents: [],
    aiMode: 'offline',
    expandedCards: new Set(),
    collapsedGroups: new Set(),
    streamedResults: [],
    scanClockTimer: null,
    scanStartedAt: 0,
    nmapLoaded: false,
    nmapLastHosts: [],
    wsLoaded: false,
    wsDuration: 10,
    verifyFilePath: '',
    epOutcome: null,
    epSevFilter: 'ALL',
    epSearch: '',
    reducedMotion: false,
  };

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------
  const $ = (id) => document.getElementById(id);

  function api() {
    return window.pywebview && window.pywebview.api ? window.pywebview.api : null;
  }

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function statusClass(status) {
    const s = String(status || '').toUpperCase();
    if (s === 'PASS') return 'pill-pass';
    if (s === 'WARN') return 'pill-warn';
    if (s === 'FAIL') return 'pill-fail';
    return 'pill-info';
  }

  function formatDuration(sec) {
    const n = Math.max(0, Math.floor(sec || 0));
    const m = Math.floor(n / 60);
    const s = n % 60;
    return `${m}:${String(s).padStart(2, '0')}`;
  }

  function isReducedMotion() {
    return state.reducedMotion || (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2800);
  }

  async function copyText(text, label = 'Copied to clipboard.') {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      showToast(label);
    } catch (_e) {
      showToast('Clipboard copy failed.');
    }
  }

  // ---------------------------------------------------------------------------
  // Navigation & Global Search
  // ---------------------------------------------------------------------------
  function renderNavigation() {
    const container = $('sidebar-nav');
    if (!container) return;
    const totalChecks = state.app ? state.app.modules.reduce((acc, m) => acc + (m.checks || 0), 0) : 23;
    container.innerHTML = NAV_STRUCTURE.map((sec) => `
      <div>
        <div class="nav-group-label">${sec.group}</div>
        <div style="display:flex; flex-direction:column; gap:4px;">
          ${sec.items.map((item) => {
            let badge = '';
            if (item.badgeKey === 'scanCount') badge = String(totalChecks || 23);
            if (item.badgeKey === 'aiMode') badge = state.aiMode === 'cloud' ? 'CLOUD' : 'LOCAL';
            if (item.badgeKey === 'epChecks') badge = String((state.app && state.app.endpoint_info && state.app.endpoint_info.expected_checks) || 65);
            const active = item.id === state.currentView;
            const labelMap = (I18N[state.lang] && I18N[state.lang].nav) || {};
            const navLabel = labelMap[item.id] || item.label;
            return `
              <button type="button" data-view="${item.id}" class="nav-btn ${active ? 'active' : ''}">
                <span class="nav-btn-left">
                  <span class="nav-dot"></span>
                  <span class="nav-text">${esc(navLabel)}</span>
                </span>
                ${badge ? `<span class="nav-badge mono">${badge}</span>` : ''}
              </button>
            `;
          }).join('')}
        </div>
      </div>
    `).join('');

    container.querySelectorAll('[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => navigateTo(btn.dataset.view));
    });
  }

  function navigateTo(viewId) {
    state.currentView = viewId;
    document.querySelectorAll('.page-section').forEach((el) => {
      el.classList.toggle('active', el.id === `view-${viewId}`);
    });
    renderNavigation();
    $('sidebar').classList.remove('mobile-open');
    $('workspace').scrollTop = 0;

    if (viewId === 'topology') refreshTopology(false);
    if (viewId === 'nmap' && !state.nmapLoaded) initNmap();
    if (viewId === 'wireshark' && !state.wsLoaded) initWireshark();
    if (viewId === 'export') refreshExportPreview();
    if (viewId === 'watch' && !$('watch-targets-input').value.trim()) populateWatchDefaults();
    if (viewId === 'endpoint') {
      const a = api();
      if (a) {
        a.ep_status().then((s) => { if (s && s.result) applyEpOutcomeMain(s.result); });
      }
    }
  }

  window.__netgitNavigate = navigateTo;

  // ---------------------------------------------------------------------------
  // Context & Dashboard Rendering
  // ---------------------------------------------------------------------------
  function updateAiContextBar(snap) {
    const bar = $('ai-ctx-bar');
    if (!bar || !snap) return;
    const dnsFirst = Array.isArray(snap.dns_servers) && snap.dns_servers.length ? snap.dns_servers[0] : '';
    const peersCount = state.lastTopology && Array.isArray(state.lastTopology.neighbors) ? state.lastTopology.neighbors.length : 0;
    const bits = [
      `<span><strong style="color:var(--violet-soft);">Host:</strong> ${esc(snap.hostname || 'Detecting…')}</span>`,
      `<span><strong style="color:var(--violet-soft);">OS:</strong> ${esc(snap.os || '–')}</span>`,
      `<span><strong style="color:var(--violet-soft);">Adapter:</strong> ${esc(snap.adapter || 'Detecting…')}</span>`,
      `<span><strong style="color:var(--violet-soft);">IP:</strong> ${esc(snap.local_ip || '–')}</span>`,
      snap.gateway ? `<span><strong style="color:var(--violet-soft);">Gateway:</strong> ${esc(snap.gateway)}</span>` : '',
      dnsFirst ? `<span><strong style="color:var(--violet-soft);">DNS:</strong> ${esc(dnsFirst)}</span>` : '',
      snap.link_speed ? `<span><strong style="color:var(--violet-soft);">Link:</strong> ${esc(snap.link_speed)}</span>` : '',
      peersCount ? `<span><strong style="color:var(--pass-color);">Topology:</strong> ${peersCount} device(s)</span>` : '',
    ].filter(Boolean);
    bar.innerHTML = bits.join(' <span style="color:var(--text-muted);">•</span> ');
  }

  function applySnapshot(snap) {
    if (!snap) return;
    state.snapshot = snap;
    $('ctx-host').textContent = snap.hostname || 'Detecting…';
    $('ctx-os').textContent = snap.os || '–';
    $('ctx-adapter').textContent = snap.adapter || 'Detecting…';
    $('ctx-ip').textContent = snap.local_ip || '–';
    const adminPill = $('ctx-admin');
    if (snap.is_admin) {
      adminPill.textContent = 'ADMIN';
      adminPill.className = 'admin-pill';
    } else {
      adminPill.textContent = 'STANDARD';
      adminPill.className = 'admin-pill std';
    }

    // Dashboard tiles
    const online = Boolean(snap.local_ip && snap.local_ip !== '-' && snap.local_ip !== '–');
    const epPill = $('dash-endpoint-pill');
    epPill.textContent = online ? 'ONLINE' : 'DETECTING';
    epPill.className = `status-pill ${online ? 'pill-pass' : 'pill-warn'}`;
    $('dash-ip').textContent = snap.local_ip || '–';
    const subParts = [snap.hostname, snap.adapter, snap.mtu ? `MTU ${snap.mtu}` : ''].filter(Boolean);
    $('dash-endpoint-sub').textContent = subParts.join(' • ') || 'Ready';
    $('dash-gw-ip').textContent = snap.gateway || 'Detecting…';
    if ($('dash-dns-val') && !state.app?.report && Array.isArray(snap.dns_servers) && snap.dns_servers.length) {
      $('dash-dns-val').textContent = snap.dns_servers[0];
    }
    updateAiContextBar(snap);

    if (!$('watch-targets-input').value.trim() && snap.gateway && !state.watchRunning) {
      populateWatchDefaults();
    }
  }

  function renderDashboardReport(bundle) {
    const dashDomains = $('dash-domains');
    const groups = (state.app && state.app.groups) || ['IT Support', 'Networking', 'Topology', 'Security'];
    const domains = (bundle && bundle.domains) || {};

    dashDomains.innerHTML = groups.map((g) => {
      const d = domains[g] || { percent: 0, label: '–' };
      return `
        <div>
          <div style="display:flex; justify-content:space-between; font-size:11.5px; margin-bottom:4px;">
            <span>${esc(g)}</span>
            <span class="mono" style="color:var(--violet-soft);">${esc(d.label)}</span>
          </div>
          <div class="progress-track"><div class="progress-fill-violet" style="width:${d.percent || 0}%;"></div></div>
        </div>
      `;
    }).join('');

    if (!bundle) {
      $('dash-bars').innerHTML = Array.from({ length: 10 }, () => '<div class="v-bar dim" style="height:28%;"></div>').join('');
      return;
    }

    const counts = bundle.counts || {};
    const analysis = bundle.analysis;
    const verdict = analysis ? String(analysis.verdict || 'done').toUpperCase() : 'COMPLETE';
    const vPill = $('dash-verdict-pill');
    vPill.textContent = verdict;
    vPill.className = `status-pill ${counts.FAIL ? 'pill-fail' : counts.WARN ? 'pill-warn' : 'pill-pass'}`;
    $('dash-scan-val').textContent = `${counts.PASS || 0} pass · ${counts.WARN || 0} warn · ${counts.FAIL || 0} fail`;
    const extraCounts = [
      counts.SKIP ? `${counts.SKIP} skipped` : '',
      counts.INFO ? `${counts.INFO} info` : '',
    ].filter(Boolean).join(' · ');
    $('dash-scan-sub').textContent = `Completed in ${bundle.duration_s} s${bundle.cancelled ? ' (partial)' : ''}${extraCounts ? ` • ${extraCounts}` : ''}`;

    const metrics = bundle.metrics || {};
    $('dash-dns-val').textContent = `DNS: ${metrics['DNS health'] || '–'}`;
    const lat = bundle.latency || {};
    const gwText = lat.gateway_ms != null ? `Gateway ${lat.gateway_ms} ms` : 'Gateway –';
    $('dash-gw-sub').textContent = `${gwText} • TLS ${metrics['TLS status'] || '–'} • Ports ${metrics['Open ports'] || '0'}`;

    // Card A bars (from measured latencies or result statuses)
    const samples = (lat.samples && lat.samples.length ? lat.samples : []);
    const barsEl = $('dash-bars');
    if (samples.length) {
      const peak = Math.max(...samples, 10);
      barsEl.innerHTML = samples.slice(0, 12).map((ms) => {
        const h = Math.max(16, Math.min(96, Math.round((ms / peak) * 90)));
        return `<div class="v-bar" title="${ms} ms" style="height:${h}%;"></div>`;
      }).join('');
      $('dash-pulse-val').textContent = `${samples[samples.length - 1]} ms`;
      $('dash-pulse-pill').textContent = `${samples.length} HOPS/SAMPLES`;
    } else {
      const list = (bundle.results || []).slice(0, 12);
      barsEl.innerHTML = (list.length ? list : Array(8).fill(null)).map((r) => {
        if (!r) return '<div class="v-bar dim" style="height:24%;"></div>';
        if (r.status === 'FAIL') return `<div class="v-bar drop" title="${esc(r.title)}: FAIL" style="height:92%;"></div>`;
        if (r.status === 'WARN') return `<div class="v-bar" title="${esc(r.title)}: WARN" style="height:68%;"></div>`;
        if (r.status === 'SKIP') return `<div class="v-bar dim" title="${esc(r.title)}: SKIP" style="height:26%;"></div>`;
        return `<div class="v-bar" title="${esc(r.title)}: PASS" style="height:82%;"></div>`;
      }).join('');
      $('dash-pulse-val').textContent = `${(bundle.results || []).length} Checks`;
      $('dash-pulse-pill').textContent = counts.FAIL ? 'ATTENTION' : 'HEALTHY';
    }

    // Card B Latency wave SVG
    $('dash-lat-val').textContent = lat.avg_ms != null ? `${lat.avg_ms} ms avg` : (metrics.Latency || '–');
    $('dash-jitter-val').textContent = lat.jitter_ms != null ? `Jitter ${lat.jitter_ms} ms` : (lat.gateway_loss != null ? `Loss ${lat.gateway_loss}%` : 'Jitter –');
    updateWaveSvg(samples);

    // Analysis summary + top findings
    const box = $('dash-analysis-box');
    if (analysis) {
      const stepsHtml = (analysis.steps || []).slice(0, 4).map((s, i) => `<div style="margin-top:4px;">${i + 1}. ${esc(s)}</div>`).join('');
      box.innerHTML = `<div style="font-weight:600; color:#FFFFFF;">${esc(analysis.summary)}</div>${stepsHtml}`;
    }

    const interesting = (bundle.results || []).filter((r) => r.status === 'FAIL' || r.status === 'WARN').slice(0, 4);
    const topEl = $('dash-top-findings');
    if (!interesting.length) {
      topEl.innerHTML = `<div class="skeuo-well" style="padding:10px 12px; font-size:12px; color:var(--pass-color);">No warnings or failures reported across ${bundle.results.length} executed check(s).</div>`;
    } else {
      topEl.innerHTML = interesting.map((r) => `
        <div class="skeuo-well" style="padding:10px 12px; display:flex; justify-content:space-between; align-items:center; gap:10px;">
          <div style="min-width:0;">
            <span class="status-pill ${statusClass(r.status)}" style="margin-right:8px;">${esc(r.status)}</span>
            <strong style="font-size:12.5px; color:#FFFFFF;">${esc(r.title)}</strong>
            <div style="font-size:11.5px; color:var(--text-secondary); margin-top:3px;">${esc(r.summary)}</div>
          </div>
          <button type="button" class="btn-skeuo" style="padding:5px 10px; font-size:11px;" data-goto="scan">Inspect</button>
        </div>
      `).join('');
      topEl.querySelectorAll('[data-goto]').forEach((b) => b.addEventListener('click', () => navigateTo(b.dataset.goto)));
    }
  }

  function updateWaveSvg(values) {
    const line = $('dash-wave-line');
    const area = $('dash-wave-area');
    const dot = $('dash-wave-dot');
    if (!line || !area || !dot) return;
    if (!values || values.length < 2) {
      line.setAttribute('d', 'M0,72 Q140,68 280,72');
      area.setAttribute('d', 'M0,72 Q140,68 280,72 L280,90 L0,90 Z');
      dot.setAttribute('cx', '275');
      dot.setAttribute('cy', '72');
      return;
    }
    const maxV = Math.max(...values, 10);
    const pts = values.map((v, idx) => {
      const x = Math.round((idx / (values.length - 1)) * 280);
      const y = Math.round(76 - (v / maxV) * 56);
      return [x, y];
    });
    const d = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x},${y}`).join(' ');
    line.setAttribute('d', d);
    area.setAttribute('d', `${d} L280,90 L0,90 Z`);
    const last = pts[pts.length - 1];
    dot.setAttribute('cx', String(last[0]));
    dot.setAttribute('cy', String(last[1]));
  }

  // ---------------------------------------------------------------------------
  // View 2: Full 360° Scan
  // ---------------------------------------------------------------------------
  function renderProfilePills() {
    const holder = $('profile-pills');
    if (!holder || !state.app) return;
    const wanted = state.selectedModules;
    holder.innerHTML = state.app.presets.map((p) => {
      const active = p.modules.length === wanted.size && p.modules.every((k) => wanted.has(k));
      return `<button type="button" data-prof="${esc(p.key)}" class="prof-btn ${active ? 'btn-violet' : 'btn-skeuo'}">${esc(p.label)}</button>`;
    }).join('');

    holder.querySelectorAll('.prof-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const preset = state.app.presets.find((x) => x.key === btn.dataset.prof);
        if (!preset) return;
        state.selectedModules = new Set(preset.modules);
        renderProfilePills();
        renderModulesGrid();
        refreshPlanCounters();
      });
    });
  }

  function renderModuleCardsInto(grid, applyFilter = true) {
    if (!grid || !state.app) return;
    grid.style.display = 'grid';
    const q = applyFilter ? state.searchQuery.trim().toLowerCase() : '';

    grid.innerHTML = state.app.groups.map((group) => {
      const allGroupMods = state.app.modules.filter((m) => m.group === group);
      const mods = applyFilter
        ? allGroupMods.filter((m) => !q || m.label.toLowerCase().includes(q) || group.toLowerCase().includes(q))
        : allGroupMods;
      const checkedCount = allGroupMods.filter((m) => state.selectedModules.has(m.key)).length;
      const allChecked = allGroupMods.length > 0 && checkedCount === allGroupMods.length;
      const isItSupport = group === 'IT Support';
      return `
        <div class="skeuo-well ${isItSupport ? 'mod-card-it' : ''}" style="padding:14px 16px; display:flex; flex-direction:column; gap:8px;">
          <div style="display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid rgba(255,255,255,0.05); padding-bottom:7px; gap:8px;">
            <label style="display:flex; align-items:center; gap:8px; cursor:pointer;">
              <input type="checkbox" data-group="${esc(group)}" class="netgit-cb cat-master-cb" ${allChecked ? 'checked' : ''} />
              <span style="font-size:11px; font-weight:700; letter-spacing:0.06em; color:var(--violet-soft);">${esc(group.toUpperCase())}</span>
              ${isItSupport ? '<span class="status-pill pill-violet" style="font-size:9px; padding:1px 6px;">TICKETING</span>' : ''}
            </label>
            <span class="mono" style="font-size:10.5px; color:var(--text-secondary);">${checkedCount}/${allGroupMods.length} mod</span>
          </div>
          ${mods.length ? mods.map((m) => `
            <label style="display:flex; align-items:center; justify-content:space-between; gap:8px; padding:4px 6px; border-radius:9px; cursor:pointer;">
              <span style="display:flex; align-items:center; gap:9px; min-width:0;">
                <input type="checkbox" data-mid="${esc(m.key)}" ${state.selectedModules.has(m.key) ? 'checked' : ''} class="netgit-cb mod-cb" />
                <span style="font-size:12px; color:var(--text-primary);">${esc(m.label)}</span>
              </span>
              <span class="mono" style="font-size:10.5px; color:var(--text-muted);">${m.checks}${m.has_stage ? '+e' : 'c'}</span>
            </label>
          `).join('') : '<div style="font-size:11.5px; color:var(--text-muted); padding:4px;">No modules match filter.</div>'}
        </div>
      `;
    }).join('');

    grid.querySelectorAll('.cat-master-cb').forEach((cb) => {
      const grp = cb.dataset.group;
      const mods = state.app.modules.filter((m) => m.group === grp);
      const cnt = mods.filter((m) => state.selectedModules.has(m.key)).length;
      cb.checked = mods.length > 0 && cnt === mods.length;
      cb.indeterminate = cnt > 0 && cnt < mods.length;
      cb.addEventListener('change', () => {
        mods.forEach((m) => {
          if (cb.checked) state.selectedModules.add(m.key);
          else state.selectedModules.delete(m.key);
        });
        renderProfilePills();
        renderModulesGrid();
        refreshPlanCounters();
        renderScanConfigModal();
      });
    });

    grid.querySelectorAll('.mod-cb').forEach((cb) => {
      cb.addEventListener('change', () => {
        if (cb.checked) state.selectedModules.add(cb.dataset.mid);
        else state.selectedModules.delete(cb.dataset.mid);
        renderProfilePills();
        renderModulesGrid();
        refreshPlanCounters();
        renderScanConfigModal();
      });
    });
  }

  function renderModulesGrid() {
    renderModuleCardsInto($('modules-grid'), true);
    renderModuleCardsInto($('dash-modules-grid'), false);
  }

  function renderScanConfigModal() {
    if (!state.app) return;
    const modal = $('scan-config-modal');
    const presetsEl = $('scan-modal-presets');
    const catsEl = $('scan-modal-cats');
    if (!modal || !presetsEl || !catsEl) return;

    const wanted = state.selectedModules;
    presetsEl.innerHTML = state.app.presets.map((p) => {
      const active = p.modules.length === wanted.size && p.modules.every((k) => wanted.has(k));
      return `<button type="button" data-mprof="${esc(p.key)}" class="modal-prof-btn ${active ? 'btn-violet' : 'btn-skeuo'}" style="padding:5px 11px; font-size:11px;">${esc(p.label)}</button>`;
    }).join('');

    presetsEl.querySelectorAll('.modal-prof-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const preset = state.app.presets.find((x) => x.key === btn.dataset.mprof);
        if (!preset) return;
        state.selectedModules = new Set(preset.modules);
        renderProfilePills();
        renderModulesGrid();
        refreshPlanCounters();
        renderScanConfigModal();
      });
    });

    catsEl.innerHTML = state.app.groups.map((grp) => {
      const mods = state.app.modules.filter((m) => m.group === grp);
      const cnt = mods.filter((m) => state.selectedModules.has(m.key)).length;
      const checksCnt = mods.filter((m) => state.selectedModules.has(m.key)).reduce((a, m) => a + (m.checks || 0) + (m.has_stage ? 1 : 0), 0);
      return `
        <label class="skeuo-well" style="display:flex; align-items:center; justify-content:space-between; gap:10px; padding:10px 12px; cursor:pointer;">
          <span style="display:flex; align-items:center; gap:9px;">
            <input type="checkbox" data-mgrp="${esc(grp)}" class="netgit-cb modal-cat-cb" ${mods.length && cnt === mods.length ? 'checked' : ''} />
            <span style="font-size:12px; font-weight:600; color:#FFFFFF;">${esc(grp)}</span>
          </span>
          <span class="mono" style="font-size:10.5px; color:var(--violet-soft);">${cnt}/${mods.length} · ${checksCnt}c</span>
        </label>
      `;
    }).join('');

    catsEl.querySelectorAll('.modal-cat-cb').forEach((cb) => {
      const grp = cb.dataset.mgrp;
      const mods = state.app.modules.filter((m) => m.group === grp);
      const cnt = mods.filter((m) => state.selectedModules.has(m.key)).length;
      cb.checked = mods.length > 0 && cnt === mods.length;
      cb.indeterminate = cnt > 0 && cnt < mods.length;
      cb.addEventListener('change', () => {
        mods.forEach((m) => {
          if (cb.checked) state.selectedModules.add(m.key);
          else state.selectedModules.delete(m.key);
        });
        renderProfilePills();
        renderModulesGrid();
        refreshPlanCounters();
        renderScanConfigModal();
      });
    });

    const totalMod = state.app.modules.length;
    const totalChecks = state.app.modules.filter((m) => state.selectedModules.has(m.key)).reduce((a, m) => a + (m.checks || 0) + (m.has_stage ? 1 : 0), 0);
    if ($('scan-modal-summary')) $('scan-modal-summary').textContent = `${state.selectedModules.size} / ${totalMod} modules · ~${totalChecks} checks`;
    if ($('scan-modal-auth-cb') && $('scan-auth-cb')) $('scan-modal-auth-cb').checked = $('scan-auth-cb').checked;
    if ($('scan-modal-topo-cb')) $('scan-modal-topo-cb').checked = state.scanAutoTopo;
    if ($('scan-modal-remediation-cb')) $('scan-modal-remediation-cb').checked = state.scanIncludeRemediation;
  }

  function openScanConfigModal() {
    renderScanConfigModal();
    $('scan-config-modal')?.classList.add('open');
  }

  function closeScanConfigModal() {
    $('scan-config-modal')?.classList.remove('open');
  }

  function openRefreshConfirmModal() {
    $('refresh-confirm-modal')?.classList.add('open');
  }

  function closeRefreshConfirmModal() {
    $('refresh-confirm-modal')?.classList.remove('open');
  }

  async function refreshPlanCounters() {
    const a = api();
    const sel = Array.from(state.selectedModules);
    if (!a) return;
    try {
      const counts = await a.count_plan(sel, gatherScanTargets());
      $('mod-counter-label').textContent = `${counts.modules} of ${counts.total_modules} (all ${counts.total_modules} visible)`;
      $('chk-counter-label').textContent = String(counts.checks + (counts.stages || 0));
      if ($('dash-mod-counter')) {
        $('dash-mod-counter').textContent = `${counts.modules} / ${counts.total_modules} selected • ${counts.checks + (counts.stages || 0)} checks`;
      }
    } catch (_e) {
      $('mod-counter-label').textContent = `${sel.length} of 11`;
      if ($('dash-mod-counter')) $('dash-mod-counter').textContent = `${sel.length} / 11 selected`;
    }
  }

  function gatherScanTargets() {
    return {
      sweep: ($('opt-sweep').value || '').trim(),
      tls: ($('opt-tls').value || '').trim(),
      sites: ($('opt-sites').value || '').trim(),
      smb_host: ($('opt-smb').value || '').trim(),
      rdp_host: ($('opt-rdp').value || '').trim(),
    };
  }

  function updateScanRing(pct, sub, head, pass, warn, fail, done, total, elapsedSec, skip = 0) {
    const clamped = Math.max(0, Math.min(100, pct));
    $('scan-ring').style.strokeDashoffset = String(RING_CIRC - (clamped / 100) * RING_CIRC);
    $('scan-bar').style.width = `${clamped}%`;
    $('scan-pct').textContent = `${Math.round(clamped)}%`;
    $('scan-sub').textContent = sub;
    $('scan-headline').textContent = head;
    $('scan-time').textContent = formatDuration(elapsedSec);
    $('scan-tally').textContent = `${done} / ${total} checks`;
    $('cnt-pass').textContent = `${pass} pass`;
    $('cnt-warn').textContent = `${warn} warn`;
    $('cnt-fail').textContent = `${fail} fail`;
    if ($('cnt-skip')) $('cnt-skip').textContent = `${skip} skip`;
  }

  function startScanClock() {
    stopScanClock();
    state.scanStartedAt = Date.now();
    state.scanClockTimer = setInterval(() => {
      if (!state.scanning) return;
      $('scan-time').textContent = formatDuration((Date.now() - state.scanStartedAt) / 1000);
    }, 500);
  }

  function stopScanClock() {
    if (state.scanClockTimer) {
      clearInterval(state.scanClockTimer);
      state.scanClockTimer = null;
    }
  }

  async function startFullScan(overrideModules = null) {
    if (state.scanning) return;
    const a = api();
    if (!a) return;
    const mods = overrideModules ? Array.from(overrideModules) : Array.from(state.selectedModules);
    if (overrideModules) {
      state.selectedModules = new Set(mods);
      renderProfilePills();
      renderModulesGrid();
      refreshPlanCounters();
    }
    const params = {
      modules: mods,
      targets: gatherScanTargets(),
      sweep_authorized: $('scan-auth-cb').checked,
    };
    const res = await a.start_scan(params);
    if (!res.ok) {
      showToast(res.error || 'Cannot start scan.');
      if (res.open_targets) {
        $('targets-panel').style.display = 'grid';
        $('targets-arrow').textContent = '▾';
      }
      if (res.needs_consent) {
        const banner = $('scan-consent-label');
        banner.classList.add('flash');
        setTimeout(() => banner.classList.remove('flash'), 2200);
      }
      return;
    }
    state.scanning = true;
    state.streamedResults = [];
    state.expandedCards.clear();
    state.collapsedGroups.clear();
    $('scan-root-banner').style.display = 'none';
    if ($('scan-quick-export')) $('scan-quick-export').style.display = 'none';
    $('run-scan-btn').disabled = true;
    $('topbar-scan-btn').disabled = true;
    if ($('topo-run-scan-btn')) $('topo-run-scan-btn').disabled = true;
    if ($('dash-run-scan-btn')) $('dash-run-scan-btn').disabled = true;
    $('cancel-scan-btn').disabled = false;
    startScanClock();
    updateScanRing(2, 'running', 'Starting Layer 1–7 checks…', 0, 0, 0, 0, res.total || 0, 0, 0);
    renderFindings();
  }

  function renderScanTopoSummary(bundle) {
    const card = $('scan-topo-summary');
    const body = $('scan-topo-body');
    if (!card || !body) return;
    const t = bundle && bundle.topology;
    if (!t) {
      card.style.display = 'none';
      return;
    }
    const bits = [
      `Adapter: ${t.adapter || '–'}`,
      `Gateway: ${t.gateway || '–'}`,
      `Subnet: ${t.subnet || '–'}`,
      `Neighbors: ${(t.neighbors || []).length}`,
      `Hops: ${(t.hops || []).length}`,
      t.vlan ? `VLAN: ${t.vlan}` : '',
      t.mtu_summary ? `MTU: ${t.mtu_summary}` : '',
    ].filter(Boolean);
    body.textContent = bits.join('  •  ');
    card.style.display = 'flex';
  }

  function renderFindings() {
    const box = $('findings-container');
    if (!box) return;
    const list = (state.app && state.app.report && !state.scanning)
      ? state.app.report.results
      : state.streamedResults;
    const q = state.searchQuery.trim().toLowerCase();
    const f = state.scanFilter;

    const qexp = $('scan-quick-export');
    if (qexp) {
      qexp.style.display = list.length && !state.scanning ? 'flex' : 'none';
    }

    const filtered = list.filter((r) => {
      if (f === 'issues' && r.status !== 'FAIL' && r.status !== 'WARN') return false;
      if (f === 'PASS' && r.status !== 'PASS') return false;
      if (f === 'SKIP' && r.status !== 'SKIP' && r.status !== 'INFO') return false;
      if (!q) return true;
      return (
        String(r.title || '').toLowerCase().includes(q) ||
        String(r.summary || '').toLowerCase().includes(q) ||
        String(r.layer || '').toLowerCase().includes(q)
      );
    });

    if (!filtered.length) {
      box.innerHTML = `<div class="skeuo-well" style="padding:14px; font-size:12px; color:var(--text-secondary);">
        ${list.length ? 'No checks match the active filter or search.' : 'Run a scan to inspect diagnostic check results.'}
      </div>`;
      return;
    }

    const groups = new Map();
    filtered.forEach((r, idx) => {
      const layer = r.layer || 'Diagnostics';
      if (!groups.has(layer)) groups.set(layer, []);
      groups.get(layer).push({ r, idx });
    });

    const cbtn = $('scan-collapse-groups-btn');
    if (cbtn) {
      const allCollapsed = groups.size > 0 && Array.from(groups.keys()).every((g) => state.collapsedGroups.has(g));
      cbtn.textContent = allCollapsed ? 'Expand Sections' : 'Collapse Sections';
    }

    box.innerHTML = Array.from(groups.entries()).map(([layer, entries]) => {
      const grpCollapsed = state.collapsedGroups.has(layer);
      const counts = entries.reduce((acc, { r }) => {
        acc[r.status] = (acc[r.status] || 0) + 1;
        return acc;
      }, {});
      const statBadges = [
        counts.FAIL ? `<span class="status-pill pill-fail">${counts.FAIL} fail</span>` : '',
        counts.WARN ? `<span class="status-pill pill-warn">${counts.WARN} warn</span>` : '',
        counts.PASS ? `<span class="status-pill pill-pass">${counts.PASS} pass</span>` : '',
      ].filter(Boolean).join(' ');

      const cardsHtml = grpCollapsed ? '' : entries.map(({ r, idx }) => {
        const key = r.check_id || `idx_${idx}`;
        const isOpen = state.expandedCards.has(key);
        const detailsHtml = (r.details || []).map((d) => `<div style="margin-top:4px; color:var(--text-secondary);">• ${esc(d)}</div>`).join('');
        const recHtml = r.recommendation
          ? `<div style="margin-top:8px; color:var(--text-primary);"><strong style="color:var(--violet-soft);">Recommendation:</strong> ${esc(r.recommendation)}</div>`
          : '';
        const cmdHtml = r.fix_command
          ? `<div class="skeuo-well cmd-box mono" style="margin-top:8px;">
               <span>${esc(r.fix_command)}</span>
               <button type="button" class="btn-skeuo copy-cmd-btn" data-cmd="${esc(r.fix_command)}" style="padding:4px 9px; font-size:10.5px;">Copy Command</button>
             </div>`
          : '';

        return `
          <div class="skeuo-card skeuo-interactive" style="overflow:hidden;">
            <button type="button" data-fkey="${esc(key)}" class="f-toggle" style="width:100%; background:none; border:none; color:inherit; padding:13px 16px; display:flex; align-items:center; justify-content:space-between; gap:12px; text-align:left; cursor:pointer;">
              <div style="min-width:0;">
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <span style="font-size:13px; font-weight:700; color:#FFFFFF;">${esc(r.title)}</span>
                  <span class="status-pill ${statusClass(r.status)}">${esc(r.status)}</span>
                </div>
                <div style="font-size:11.5px; color:var(--text-secondary); margin-top:4px;">${esc(r.summary)}</div>
              </div>
              <span style="font-size:11px; color:var(--text-secondary);">${isOpen ? '▲' : '▼'}</span>
            </button>
            <div style="display:${isOpen ? 'block' : 'none'}; padding:10px 16px 14px; border-top:1px solid rgba(255,255,255,0.05); font-size:12px;">
              ${detailsHtml}${recHtml}${cmdHtml}
            </div>
          </div>
        `;
      }).join('');

      return `
        <div style="display:flex; flex-direction:column; gap:8px;">
          <button type="button" data-layer="${esc(layer)}" class="skeuo-well layer-toggle-btn" style="padding:9px 14px; display:flex; justify-content:space-between; align-items:center; gap:10px; border:1px solid rgba(168,85,247,0.22); cursor:pointer; color:inherit; text-align:left;">
            <span style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
              <span style="font-size:12px; font-weight:700; color:var(--violet-soft);">${esc(layer)}</span>
              <span class="mono" style="font-size:11px; color:var(--text-muted);">(${entries.length})</span>
            </span>
            <span style="display:flex; align-items:center; gap:6px;">
              ${statBadges}
              <span style="font-size:11px; color:var(--text-secondary); margin-left:4px;">${grpCollapsed ? '▸' : '▾'}</span>
            </span>
          </button>
          ${cardsHtml}
        </div>
      `;
    }).join('');

    box.querySelectorAll('.layer-toggle-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const layer = btn.dataset.layer;
        if (state.collapsedGroups.has(layer)) state.collapsedGroups.delete(layer);
        else state.collapsedGroups.add(layer);
        renderFindings();
      });
    });

    box.querySelectorAll('.f-toggle').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.fkey;
        if (state.expandedCards.has(key)) state.expandedCards.delete(key);
        else state.expandedCards.add(key);
        renderFindings();
      });
    });

    box.querySelectorAll('.copy-cmd-btn').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyText(btn.dataset.cmd, 'Fix command copied.');
      });
    });
  }

  function renderRootBanner(bundle) {
    const banner = $('scan-root-banner');
    if (!banner || !bundle || !bundle.analysis) {
      if (banner) banner.style.display = 'none';
      return;
    }
    const a = bundle.analysis;
    const primary = a.primary;
    const steps = (a.steps || []).map((s, i) => `<div>${i + 1}. ${esc(s)}</div>`).join('');
    const cmd = primary && primary.fix_command ? `
      <div class="skeuo-well cmd-box mono">
        <span>${esc(primary.fix_command)}</span>
        <button type="button" id="banner-copy-cmd" class="btn-skeuo" style="padding:4px 9px; font-size:10.5px;">Copy Command</button>
      </div>` : '';

    banner.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
        <span class="status-pill pill-violet">AI ROOT-CAUSE SUMMARY • ${esc(String(a.verdict || '').toUpperCase())}</span>
        <button type="button" class="btn-skeuo" id="banner-ask-ai" style="padding:5px 10px; font-size:11px;">Ask AI Assistant</button>
      </div>
      <div style="font-size:13px; color:#FFFFFF; font-weight:600; line-height:1.45;">${esc(a.summary)}</div>
      ${steps ? `<div style="font-size:12px; color:var(--text-secondary); display:flex; flex-direction:column; gap:4px;">${steps}</div>` : ''}
      ${cmd}
    `;
    banner.style.display = 'flex';
    $('banner-ask-ai').addEventListener('click', () => navigateTo('assistant'));
    if ($('banner-copy-cmd')) {
      $('banner-copy-cmd').addEventListener('click', () => copyText(primary.fix_command, 'Command copied.'));
    }
  }

  // ---------------------------------------------------------------------------
  // View 3: Topology
  // ---------------------------------------------------------------------------
  async function refreshTopology(forceSnapshot = false) {
    const a = api();
    if (!a) return;
    const anon = $('topo-anon-cb').checked;
    const res = await a.get_topology(anon, forceSnapshot);
    if (!res.ok || !res.topology) return;
    renderTopologyData(res.topology);
  }

  function renderTopologyData(t) {
    state.lastTopology = t;
    if (state.snapshot) updateAiContextBar(state.snapshot);
    const vlanLabel = t.vlan ? `VLAN ${t.vlan}` : 'VLAN N/A';
    $('topo-badge').textContent = `${t.subnet || 'No subnet'} • ${vlanLabel}`;
    const srcBadge = $('topo-discovery-source');
    if (srcBadge) {
      srcBadge.textContent = `Discovery: ${t.discovery_source || 'ARP'}`;
    }
    const devBadge = $('topo-device-class');
    const devInfo = t.device_info || {};
    if (devBadge) {
      devBadge.textContent = `${devInfo.label || 'Workstation / PC'} · This Device`;
      devBadge.title = devInfo.reason || 'Classified local endpoint role';
      devBadge.className = 'status-pill pill-violet';
    }
    $('topo-mtu-badge').textContent = `${t.adapter || 'Adapter'} • ${(t.hops || []).length} hop(s)${t.mtu_summary ? ` • ${t.mtu_summary}` : ''}`;
    const peerList = t.neighbors || [];
    $('topo-neigh-badge').textContent = `${peerList.length} device(s)`;
    const copyBtn = $('topo-copy-btn');
    if (copyBtn) copyBtn.textContent = t.anonymized ? 'Copy Anonymized Summary' : 'Copy Raw Summary';

    renderTopologyDiagram(t);

    const metaBox = $('topo-meta-box');
    if (metaBox) {
      const dnsList = (t.dns_servers || []).join(', ') || '–';
      metaBox.innerHTML = [
        `<span>This Device: <strong class="mono" style="color:#E9D5FF;">${esc(t.hostname || 'This PC')} (${esc(t.local_ip || '–')})</strong></span>`,
        `<span>Gateway MAC: <strong class="mono">${esc(t.gateway_mac || '–')}</strong></span>`,
        `<span>VLAN: <strong class="mono">${esc(t.vlan || '–')}</strong></span>`,
        `<span>DNS: <strong class="mono">${esc(dnsList)}</strong></span>`,
        t.mtu_summary ? `<span>MTU: <strong>${esc(t.mtu_summary)}</strong></span>` : '',
      ].filter(Boolean).join(' &nbsp;•&nbsp; ');
    }

    const inetTxt = t.internet_ok === true ? 'Reachable' : t.internet_ok === false ? 'Unreachable' : 'Not tested';
    const inetColor = t.internet_ok === true ? 'var(--pass-color)' : t.internet_ok === false ? 'var(--fail-color)' : 'var(--violet-soft)';
    const dnsStr = (t.dns_servers || []).slice(0, 2).join(', ') || 'No DNS';

    $('topo-flow').innerHTML = `
      <div class="skeuo-well topo-node topo-node-self">
        <div style="font-size:10px; color:#4ADE80; font-weight:800; letter-spacing:0.06em;">THIS DEVICE</div>
        <div style="font-size:13px; font-weight:700; color:#FFFFFF; margin-top:4px;">${esc(t.hostname || 'This PC')}</div>
        <div class="mono" style="font-size:11px; color:#E9D5FF; margin-top:3px;">${esc(t.local_ip || '–')}</div>
      </div>
      <div class="skeuo-well topo-node">
        <div style="font-size:10px; color:var(--text-secondary); font-weight:700;">INTERFACE</div>
        <div style="font-size:13px; font-weight:700; color:#FFFFFF; margin-top:4px;">${esc(t.adapter || 'None')}</div>
        <div class="mono" style="font-size:11px; color:var(--pass-color); margin-top:3px;">${esc(vlanLabel)}</div>
      </div>
      <div class="skeuo-well topo-node">
        <div style="font-size:10px; color:var(--text-secondary); font-weight:700;">GATEWAY</div>
        <div style="font-size:13px; font-weight:700; color:#FFFFFF; margin-top:4px;">Default Router</div>
        <div class="mono" style="font-size:11px; color:var(--text-primary); margin-top:3px;">${esc(t.gateway || '–')}</div>
      </div>
      <div class="skeuo-well topo-node">
        <div style="font-size:10px; color:var(--text-secondary); font-weight:700;">TRANSIT PATH</div>
        <div style="font-size:13px; font-weight:700; color:#FFFFFF; margin-top:4px;">${(t.hops || []).length} Hop(s)</div>
        <div class="mono" style="font-size:11px; color:var(--text-secondary); margin-top:3px;">${(t.routes || []).length} Route(s)</div>
      </div>
      <div class="skeuo-well topo-node">
        <div style="font-size:10px; color:var(--violet-soft); font-weight:700;">INTERNET / DNS</div>
        <div style="font-size:12.5px; font-weight:700; color:#FFFFFF; margin-top:4px;">${esc(dnsStr)}</div>
        <div class="mono" style="font-size:11px; color:${inetColor}; margin-top:3px;">${esc(inetTxt)}</div>
      </div>
    `;

    const hopsEl = $('topo-hops-list');
    const blocks = [];
    if (t.hops && t.hops.length) {
      blocks.push('<div style="font-size:11px; font-weight:700; color:var(--violet-soft);">PATH TRACE HOPS</div>');
      t.hops.forEach((h) => {
        const ms = h.avg_ms != null ? `${h.avg_ms} ms` : 'timeout / *';
        const clr = h.avg_ms == null ? 'var(--text-muted)' : h.avg_ms > 80 ? 'var(--warn-color)' : 'var(--pass-color)';
        blocks.push(`
          <div class="skeuo-well" style="padding:10px 12px; display:flex; justify-content:space-between; font-size:12px;">
            <span>Hop ${esc(h.hop)}</span>
            <span class="mono" style="color:${clr};">${esc(h.ip || '*')} (${esc(ms)})</span>
          </div>
        `);
      });
    }
    if (t.routes && t.routes.length) {
      blocks.push(`<div style="font-size:11px; font-weight:700; color:var(--text-secondary); margin-top:${blocks.length ? '8px' : '0'};">ROUTING TABLE</div>`);
      t.routes.slice(0, 10).forEach((r) => {
        blocks.push(`
          <div class="skeuo-well" style="padding:9px 12px; display:flex; justify-content:space-between; gap:8px; font-size:12px;">
            <span class="mono">${esc(r.prefix || 'route')}${r.metric ? ` <span style="color:var(--text-muted);">(${esc(r.metric)})</span>` : ''}</span>
            <span class="mono" style="color:var(--violet-soft);">via ${esc(r.next_hop || 'on-link')}</span>
          </div>
        `);
      });
    }
    hopsEl.innerHTML = blocks.length
      ? blocks.join('')
      : '<div class="skeuo-well" style="padding:12px; font-size:12px; color:var(--text-secondary);">Run a Full 360° Scan (or click Run Topology Scan) to populate path hops and routes.</div>';

    const neighEl = $('topo-neighbors-list');
    const hasSelfInPeers = peerList.some((n) => n.is_self || (t.local_ip && n.ip === t.local_ip));
    const displayList = hasSelfInPeers
      ? [...peerList]
      : [
          {
            ip: t.local_ip || '–',
            mac: t.self_mac || 'Local NIC',
            hostname: t.hostname || 'This PC',
            vendor: (t.device_info && t.device_info.label) || 'Workstation',
            state: 'Local Host',
            role: 'This Device',
            is_self: true,
            source: 'local',
          },
          ...peerList,
        ];
    if (displayList.length) {
      neighEl.innerHTML = displayList.map((n) => {
        const isSelf = Boolean(n.is_self);
        const hostTitle = n.hostname || (isSelf ? (t.hostname || 'This PC') : '');
        const pillCls = isSelf ? 'badge-self' : (n.role.includes('gateway') || n.role.includes('Gateway') ? 'pill-violet' : 'pill-info');
        return `
          <div class="skeuo-well ${isSelf ? 'topo-self-row' : ''}" style="padding:10px 12px; display:flex; justify-content:space-between; align-items:center; font-size:12px; gap:10px; flex-wrap:wrap;">
            <div style="display:flex; flex-direction:column; gap:2px; min-width:0;">
              <strong style="color:#FFFFFF; font-size:12.5px;">${esc(hostTitle || n.ip)}</strong>
              <span class="mono" style="color:var(--text-secondary); font-size:11px;">${esc(n.ip)} · ${esc(n.mac || 'MAC pending')}${n.vendor ? ` · ${esc(n.vendor)}` : ''}</span>
            </div>
            <span class="status-pill ${pillCls}">${isSelf ? 'THIS DEVICE' : esc(n.role)}</span>
          </div>
        `;
      }).join('');
    } else {
      neighEl.innerHTML = '<div class="skeuo-well" style="padding:12px; font-size:12px; color:var(--text-secondary);">No LAN neighbors discovered yet.</div>';
    }
  }

  function renderTopologyDiagram(t) {
    const svg = $('topo-diagram-svg');
    const inspector = $('topo-node-inspector');
    if (!svg) return;
    const devInfo = t.device_info || {};
    const devLabel = devInfo.label || 'Workstation / PC';
    const vlanTag = t.vlan ? `VLAN ${t.vlan}` : 'Untagged LAN';
    const neighList = (t.neighbors || []).filter((n) => !n.is_self && !(n.role || '').toLowerCase().includes('gateway')).slice(0, 9);
    const hopCount = (t.hops || []).length;
    const firstHop = (t.hops || []).find((h) => h.ip && h.ip !== t.gateway) || null;
    const inetOk = t.internet_ok === true;
    const inetDown = t.internet_ok === false;
    const inetStroke = inetOk ? '#22C55E' : inetDown ? '#EF4444' : '#A855F7';
    const dnsStr = (t.dns_servers || []).slice(0, 2).join(', ') || 'No DNS configured';

    const rows = Math.max(1, Math.ceil(neighList.length / 3));
    const svgHeight = Math.max(270, 175 + rows * 92);
    svg.setAttribute('viewBox', `0 0 920 ${svgHeight}`);

    const nodeCard = (x, y, w, h, title, sub, badge, kind, detail, accent = '#9333EA', isSelf = false) => {
      const icons = {
        router: '<rect x="-10" y="-6" width="20" height="12" rx="3" fill="#18191E" stroke="#C084FC" stroke-width="1.6"/><circle cx="-4" cy="0" r="1.6" fill="#22C55E"/><circle cx="2" cy="0" r="1.6" fill="#A855F7"/><line x1="-6" y1="-6" x2="-6" y2="-11" stroke="#C084FC" stroke-width="1.5"/><line x1="6" y1="-6" x2="6" y2="-11" stroke="#C084FC" stroke-width="1.5"/>',
        server: '<rect x="-8" y="-9" width="16" height="18" rx="3" fill="#18191E" stroke="#C084FC" stroke-width="1.6"/><line x1="-5" y1="-3" x2="5" y2="-3" stroke="#9333EA" stroke-width="1.5"/><line x1="-5" y1="3" x2="5" y2="3" stroke="#9333EA" stroke-width="1.5"/>',
        switch: '<rect x="-11" y="-5" width="22" height="10" rx="2" fill="#18191E" stroke="#A855F7" stroke-width="1.5"/><path d="M-6,-1 L-2,-1 M2,-1 L6,-1 M-6,2 L6,2" stroke="#C084FC" stroke-width="1.3"/>',
        cloud: `<path d="M-9,5 C-13,5 -14,-1 -9,-2 C-8,-8 2,-9 5,-3 C11,-4 13,5 7,5 Z" fill="#18191E" stroke="${inetStroke}" stroke-width="1.6"/>`,
      };
      const fallbackIcon = '<rect x="-9" y="-7" width="18" height="12" rx="2.5" fill="#18191E" stroke="#C084FC" stroke-width="1.6"/><line x1="-5" y1="8" x2="5" y2="8" stroke="#9CA3AF" stroke-width="1.8"/>';
      const ic = icons[kind] || fallbackIcon;
      const halo = isSelf
        ? `<rect x="${x - 3}" y="${y - 3}" width="${w + 6}" height="${h + 6}" rx="17" fill="none" stroke="#4ADE80" stroke-opacity="0.55" stroke-width="1.4" />
           <rect x="${x + w - 82}" y="${y - 9}" width="76" height="17" rx="8" fill="#14532D" stroke="#4ADE80" stroke-width="1" />
           <text x="${x + w - 44}" y="${y + 2}" text-anchor="middle" fill="#4ADE80" font-size="8.5" font-weight="800" font-family="Consolas, monospace">THIS DEVICE</text>`
        : '';
      return `
        <g class="topo-svg-node" data-detail="${esc(detail)}" style="cursor:pointer;">
          ${halo}
          <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="14" fill="${isSelf ? '#221D32' : '#1E2026'}" stroke="${accent}" stroke-opacity="${isSelf ? '0.92' : '0.55'}" stroke-width="${isSelf ? '2' : '1.5'}" />
          <g transform="translate(${x + 22}, ${y + 22})">${ic}</g>
          <text x="${x + 42}" y="${y + 20}" fill="#FFFFFF" font-size="11.5" font-weight="700" font-family="Segoe UI, sans-serif">${esc(String(title || '').slice(0, 22))}</text>
          <text x="${x + 42}" y="${y + 35}" fill="#9CA3AF" font-size="10.2" font-family="Consolas, monospace">${esc(String(sub || '').slice(0, 26))}</text>
          <text x="${x + 12}" y="${y + h - 10}" fill="${isSelf ? '#4ADE80' : '#C084FC'}" font-size="9.5" font-weight="700" font-family="Consolas, monospace">${esc(String(badge || '').slice(0, 30))}</text>
        </g>
      `;
    };

    const neighborNodes = neighList.map((n, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      const nx = 185 + col * 235;
      const ny = 178 + row * 88;
      const peerTitle = n.hostname || n.ip || 'LAN Peer';
      const peerSub = n.hostname ? `${n.ip} • ${n.mac || ''}` : `${n.mac || 'MAC pending'}`;
      const peerBadge = n.vendor ? `${n.vendor} (${n.source || 'ARP'})` : `${n.role} (${n.source || 'ARP'})`;
      return `
        <path d="M315,112 L315,${ny - 18} L${nx + 105},${ny - 18} L${nx + 105},${ny}" fill="none" stroke="rgba(168,85,247,0.40)" stroke-width="1.5" stroke-dasharray="4 3" />
        ${nodeCard(
          nx, ny, 210, 70, peerTitle, peerSub, peerBadge, n.device_kind || 'endpoint',
          `LAN Peer ${n.hostname || n.ip} • IP ${n.ip} • MAC ${n.mac} • Vendor: ${n.vendor || 'Unknown'} • Source: ${n.source || 'ARP'}`,
          '#8B5CF6',
          false
        )}
      `;
    }).join('');

    const gwPeer = (t.neighbors || []).find((n) => n.ip === t.gateway);
    const gwTitle = (gwPeer && gwPeer.hostname) ? gwPeer.hostname : 'Default Gateway';

    svg.innerHTML = `
      <defs>
        <marker id="topoArrow" viewBox="0 0 10 10" refX="7" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 8 5 L 0 9 z" fill="#A855F7" />
        </marker>
      </defs>
      <!-- Structural Backbone Links -->
      <line x1="194" y1="68" x2="238" y2="68" stroke="#4ADE80" stroke-width="2.4" marker-end="url(#topoArrow)" />
      <line x1="404" y1="68" x2="452" y2="68" stroke="#9333EA" stroke-width="2.2" marker-end="url(#topoArrow)" />
      <line x1="622" y1="68" x2="670" y2="68" stroke="${inetStroke}" stroke-width="2.2" stroke-dasharray="${hopCount ? 'none' : '5 4'}" marker-end="url(#topoArrow)" />

      <!-- Node 1: Highlighted Local Endpoint (This Device) -->
      ${nodeCard(
        14, 24, 180, 88, t.hostname || 'This PC', t.local_ip || '–', `${devLabel} • ${vlanTag}`,
        devInfo.icon || 'workstation',
        `THIS DEVICE (${devLabel}): Host ${t.hostname || 'This PC'}, Adapter ${t.adapter || '–'}, IP ${t.local_ip || '–'}, MAC ${t.self_mac || '–'}`,
        '#C084FC',
        true
      )}
      <!-- Node 2: Adapter / Local Segment Switch -->
      ${nodeCard(
        238, 24, 166, 88, t.adapter || 'Interface', t.subnet || 'Local Segment', `${peerListCount(t)} peer(s) • ${t.discovery_source || 'ARP'}`,
        'switch',
        `Local Link Segment: Adapter ${t.adapter || '–'}, Subnet ${t.subnet || '–'}, ${vlanTag}, Discovery: ${t.discovery_source || 'ARP'}`,
        '#8B5CF6'
      )}
      <!-- Node 3: Default Gateway Router -->
      ${nodeCard(
        452, 24, 170, 88, gwTitle, t.gateway || 'No Gateway', t.gateway_mac || 'Router / Gateway',
        'router',
        `Gateway Router: ${gwTitle} • IP ${t.gateway || 'None'}, MAC ${t.gateway_mac || 'Pending'}, Routes: ${(t.routes || []).length}`,
        '#A855F7'
      )}
      <!-- Node 4: Upstream / Transit / DNS Cloud -->
      ${nodeCard(
        670, 24, 234, 88,
        inetOk ? 'Internet Online' : inetDown ? 'Internet Blocked' : 'WAN & DNS Path',
        dnsStr,
        firstHop ? `Hop 2: ${firstHop.ip} (${firstHop.avg_ms ?? '*'} ms)` : `${hopCount} transit hop(s)`,
        'cloud',
        `Upstream Path: ${hopCount} hop(s), DNS: ${dnsStr}, Status: ${inetOk ? 'Reachable' : inetDown ? 'Unreachable' : 'Run Topology Scan to measure'}`,
        inetStroke
      )}

      ${neighborNodes || '<text x="260" y="195" fill="#6B7280" font-size="11.5" font-family="Segoe UI, sans-serif">Click Refresh Neighbors or Run Topology Scan to discover LAN devices &amp; hostnames.</text>'}
    `;

    svg.querySelectorAll('.topo-svg-node').forEach((el) => {
      el.addEventListener('click', () => {
        if (inspector) inspector.textContent = el.dataset.detail || '';
      });
    });
  }

  function peerListCount(t) {
    return (t && Array.isArray(t.neighbors)) ? t.neighbors.length : 0;
  }

  // ---------------------------------------------------------------------------
  // View 4: Watch Mode
  // ---------------------------------------------------------------------------
  async function populateWatchDefaults() {
    const a = api();
    if (!a) return;
    const list = await a.default_watch_targets();
    $('watch-targets-input').value = (list || []).join(', ');
  }

  function renderWatchSample(data) {
    const cardsEl = $('watch-cards');
    const verdictEl = $('watch-verdict');
    if (data.verdict) {
      verdictEl.textContent = data.verdict;
      verdictEl.style.color = data.verdict_level === 'fail' ? 'var(--fail-color)'
        : data.verdict_level === 'warn' ? 'var(--warn-color)' : 'var(--pass-color)';
    }
    if (data.throughput) {
      const tp = data.throughput;
      if ($('watch-sum-speed')) {
        $('watch-sum-speed').textContent = tp.down_mbps != null ? `↓ ${tp.down_mbps} Mbps` : 'Measuring…';
      }
      if ($('watch-sum-upload')) {
        $('watch-sum-upload').textContent = tp.up_mbps != null ? `↑ ${tp.up_mbps} Mbps upload` : 'RX / TX interface rate';
      }
      if ($('watch-sum-link')) {
        $('watch-sum-link').textContent = tp.link_speed || 'Auto';
      }
      if ($('watch-sum-peak')) {
        $('watch-sum-peak').textContent = `Peak RX: ${tp.peak_down_mbps != null ? `${tp.peak_down_mbps} Mbps` : '–'}`;
      }
    }
    if (data.stats) {
      const avgs = data.stats.map((s) => s.avg).filter((v) => v != null);
      const jits = data.stats.map((s) => s.jitter).filter((v) => v != null);
      if ($('watch-sum-lat')) {
        $('watch-sum-lat').textContent = avgs.length ? `${(avgs.reduce((a, b) => a + b, 0) / avgs.length).toFixed(1)} ms` : '–';
      }
      if ($('watch-sum-jitter')) {
        $('watch-sum-jitter').textContent = jits.length ? `${Math.max(...jits).toFixed(1)} ms` : '0.0 ms';
      }
      cardsEl.innerHTML = data.stats.map((s) => {
        const badgeCls = s.latency == null ? 'pill-fail' : s.latency > 100 ? 'pill-warn' : 'pill-pass';
        const badgeText = s.latency == null ? 'LOST' : `${s.latency} ms`;
        const recent = (s.recent || []).slice(-24);
        const peak = Math.max(...recent.filter((v) => v != null), 20);
        const bars = recent.map((v) => v == null
          ? '<div class="v-bar drop" style="height:90%;"></div>'
          : `<div class="v-bar" style="height:${Math.max(12, Math.min(95, Math.round((v / peak) * 90)))}%;"></div>`
        ).join('');
        return `
          <div class="skeuo-card card-pad" style="display:flex; flex-direction:column; gap:10px;">
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <span class="mono" style="font-size:13px; font-weight:700; color:#FFFFFF;">${esc(s.target)}</span>
              <span class="status-pill watch-card-badge ${badgeCls}">${esc(badgeText)}</span>
            </div>
            <div style="display:grid; grid-template-columns:repeat(3,1fr); gap:6px; font-size:11px;">
              <div><div style="color:var(--text-muted);">Sent</div><div class="mono">${esc(s.sent)}</div></div>
              <div><div style="color:var(--text-muted);">Loss</div><div class="mono">${esc(s.loss)}%</div></div>
              <div><div style="color:var(--text-muted);">Drops</div><div class="mono">${esc(s.drops)}</div></div>
              <div><div style="color:var(--text-muted);">Avg</div><div class="mono">${s.avg != null ? `${s.avg} ms` : '–'}</div></div>
              <div><div style="color:var(--text-muted);">Jitter</div><div class="mono">${s.jitter != null ? `${s.jitter} ms` : '–'}</div></div>
              <div><div style="color:var(--text-muted);">Min/Max</div><div class="mono">${s.min != null ? `${s.min}/${s.max}` : '–'}</div></div>
            </div>
            <div class="skeuo-well violet-bars" style="height:54px; padding:6px 8px;">${bars || '<div class="v-bar dim" style="height:20%;"></div>'}</div>
          </div>
        `;
      }).join('');
    }
    if (Array.isArray(data.events) && data.events.length) {
      state.watchTransitions = data.events.slice().reverse();
    }
    if (data.event) {
      const ts = new Date().toTimeString().slice(0, 8);
      state.watchEvents.unshift({ ts, ...data.event });
      if (state.watchEvents.length > 200) state.watchEvents.pop();
      renderWatchLog();
    }
  }

  function renderWatchLog() {
    const box = $('watch-log');
    if (!box) return;
    const rows = state.watchEvents.filter((e) => state.watchFilter === 'all' || e.level !== 'pass');
    const transitions = (state.watchTransitions || []).map((line) => {
      const isDrop = line.includes('DROP');
      return `<div style="color:${isDrop ? 'var(--fail-color)' : 'var(--pass-color)'}; font-weight:600;">${esc(line)}</div>`;
    });
    const sampleRows = rows.slice(0, 100).map((r) => {
      const clr = r.level === 'fail' ? 'var(--fail-color)' : r.level === 'warn' ? 'var(--warn-color)' : 'var(--violet-soft)';
      return `<div><span style="color:${clr};">[${esc(r.ts)}]</span> ${esc(r.text)}</div>`;
    });
    const all = [...transitions, ...sampleRows];
    box.innerHTML = all.length ? all.join('') : '<div style="color:var(--text-secondary);">No matching watch events yet.</div>';
  }

  // ---------------------------------------------------------------------------
  // View 5: Compare PCs
  // ---------------------------------------------------------------------------
  function renderCompareResult(res) {
    if (!res) return;
    if (res.error) {
      showToast(res.error);
      return;
    }
    const renderSide = (el, info) => {
      if (!info) return;
      el.innerHTML = `
        <div style="display:flex; flex-direction:column; gap:6px;">
          <div style="font-weight:700; color:#FFFFFF;">${esc(info.label)}</div>
          <div style="display:flex; justify-content:space-between;"><span style="color:var(--text-secondary);">Host / OS</span><span class="mono">${esc(info.hostname)} · ${esc(info.os)}</span></div>
          <div style="display:flex; justify-content:space-between;"><span style="color:var(--text-secondary);">Adapter</span><span class="mono">${esc(info.adapter)} (${esc(info.local_ip)})</span></div>
          <div style="display:flex; justify-content:space-between;"><span style="color:var(--text-secondary);">Gateway / DNS</span><span class="mono">${esc(info.gateway)} / ${esc(info.dns)}</span></div>
          <div style="display:flex; justify-content:space-between;"><span style="color:var(--text-secondary);">TLS / Counts</span><span class="mono">${esc(info.tls)} · P:${info.counts.PASS || 0} W:${info.counts.WARN || 0} F:${info.counts.FAIL || 0}</span></div>
        </div>
      `;
    };
    renderSide($('cmp-left-box'), res.left);
    renderSide($('cmp-right-box'), res.right);
    $('cmp-message').textContent = res.message || '';
    const warnEl = $('cmp-anon-warn');
    if (warnEl) {
      if (res.anonymized_warning && res.note) {
        warnEl.textContent = res.note;
        warnEl.style.display = 'block';
      } else {
        warnEl.style.display = 'none';
      }
    }

    const wrap = $('cmp-table-wrap');
    if (!res.differences || !res.differences.length) {
      wrap.innerHTML = '';
      return;
    }
    wrap.innerHTML = `
      <table class="data-table">
        <thead>
          <tr><th>Area</th><th>Check / Setting</th><th>Baseline</th><th>Target</th></tr>
        </thead>
        <tbody>
          ${res.differences.map((d) => `
            <tr>
              <td><span class="status-pill ${d.important ? 'pill-fail' : 'pill-violet'}">${d.important ? 'KEY' : 'DIFF'}</span></td>
              <td><strong>${esc(d.title)}</strong> <span style="color:var(--text-secondary);">(${esc(d.item)})</span></td>
              <td class="mono">${esc(d.left)}</td>
              <td class="mono" style="color:var(--violet-soft);">${esc(d.right)}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  // ---------------------------------------------------------------------------
  // View 6: AI Assistant & Interactive Violet Bot
  // ---------------------------------------------------------------------------
  function initBotAnimation() {
    const pupilL = $('bot-pupil-l');
    const pupilR = $('bot-pupil-r');
    const glintL = $('bot-glint-l');
    const glintR = $('bot-glint-r');
    const lidL = $('bot-lid-l');
    const lidR = $('bot-lid-r');
    const botStage = $('bot-stage');
    const headGroup = $('bot-head-group');
    const motionLabel = $('bot-motion-label');

    const sbWidget = $('sidebar-bot-widget');
    const sbPupilL = $('sb-bot-pupil-l');
    const sbPupilR = $('sb-bot-pupil-r');
    const sbLidL = $('sb-bot-lid-l');
    const sbLidR = $('sb-bot-lid-r');
    const sbHead = $('sb-bot-head');
    const sbStatus = $('sb-bot-status-pill');

    if (sbWidget) {
      sbWidget.addEventListener('click', () => navigateTo('assistant'));
    }

    if (isReducedMotion()) {
      if (motionLabel) motionLabel.textContent = 'Reduced motion active';
      return;
    }

    const resetSidebarBot = () => {
      if (!sbWidget) return;
      sbWidget.classList.remove('is-near', 'is-waving');
      if (sbStatus) sbStatus.textContent = 'AI Assistant';
      if (sbPupilL && sbPupilR) {
        sbPupilL.setAttribute('cx', '46.5');
        sbPupilL.setAttribute('cy', '45');
        sbPupilR.setAttribute('cx', '69.5');
        sbPupilR.setAttribute('cy', '45');
      }
      if (sbHead) sbHead.setAttribute('transform', 'translate(0, 0)');
    };

    if (sbWidget) {
      sbWidget.addEventListener('mouseleave', resetSidebarBot);
      sbWidget.addEventListener('mouseenter', () => {
        sbWidget.classList.add('is-near', 'is-waving');
        if (sbStatus) sbStatus.textContent = 'Hello!';
      });
    }

    if (botStage) {
      botStage.addEventListener('mouseenter', () => botStage.classList.add('is-waving'));
      botStage.addEventListener('mouseleave', () => botStage.classList.remove('is-waving'));
    }

    window.addEventListener('mousemove', (e) => {
      if (isReducedMotion()) return;

      // Always track cursor subtly on bottom-navigation AI assistant bot + wave when near
      if (sbWidget) {
        const sr = sbWidget.getBoundingClientRect();
        if (sr.width) {
          const cx = sr.left + Math.min(44, sr.width * 0.25);
          const cy = sr.top + sr.height / 2;
          const dist = Math.hypot(e.clientX - cx, e.clientY - cy);
          const near = dist <= 185;
          sbWidget.classList.toggle('is-near', near);
          sbWidget.classList.toggle('is-waving', near);
          if (sbStatus) sbStatus.textContent = near ? 'Hello!' : 'AI Assistant';
          if (near) {
            const dx = Math.max(-1, Math.min(1, (e.clientX - cx) / 140));
            const dy = Math.max(-1, Math.min(1, (e.clientY - cy) / 140));
            if (sbPupilL && sbPupilR) {
              sbPupilL.setAttribute('cx', (46.5 + dx * 3.1).toFixed(1));
              sbPupilL.setAttribute('cy', (45 + dy * 2.2).toFixed(1));
              sbPupilR.setAttribute('cx', (69.5 + dx * 3.1).toFixed(1));
              sbPupilR.setAttribute('cy', (45 + dy * 2.2).toFixed(1));
            }
            if (sbHead) {
              sbHead.setAttribute('transform', `translate(${(dx * 1.4).toFixed(1)}, ${(dy * 1.0).toFixed(1)})`);
            }
          } else {
            resetSidebarBot();
          }
        }
      }

      if (state.currentView !== 'assistant' || !botStage) return;
      const r = botStage.getBoundingClientRect();
      if (!r.width) return;
      const dx = Math.max(-1, Math.min(1, (e.clientX - (r.left + r.width / 2)) / 210));
      const dy = Math.max(-1, Math.min(1, (e.clientY - (r.top + r.height / 2)) / 210));
      const pxL = 62 + dx * 4.2;
      const pxR = 96 + dx * 4.2;
      const py = 61 + dy * 2.6;
      if (pupilL && pupilR && glintL && glintR) {
        pupilL.setAttribute('cx', pxL.toFixed(1));
        pupilL.setAttribute('cy', py.toFixed(1));
        pupilR.setAttribute('cx', pxR.toFixed(1));
        pupilR.setAttribute('cy', py.toFixed(1));
        glintL.setAttribute('cx', (pxL - 1.5).toFixed(1));
        glintL.setAttribute('cy', (py - 1.5).toFixed(1));
        glintR.setAttribute('cx', (pxR - 1.5).toFixed(1));
        glintR.setAttribute('cy', (py - 1.5).toFixed(1));
      }
      if (headGroup) headGroup.setAttribute('transform', `translate(${(dx * 2.1).toFixed(1)}, ${(dy * 1.4).toFixed(1)})`);
    });

    document.addEventListener('mouseleave', resetSidebarBot);

    function blinkBot() {
      if (isReducedMotion()) return;
      if (lidL && lidR) { lidL.style.display = 'block'; lidR.style.display = 'block'; }
      if (sbLidL && sbLidR) { sbLidL.style.display = 'block'; sbLidR.style.display = 'block'; }
      setTimeout(() => {
        if (lidL && lidR) { lidL.style.display = 'none'; lidR.style.display = 'none'; }
        if (sbLidL && sbLidR) { sbLidL.style.display = 'none'; sbLidR.style.display = 'none'; }
      }, 145);
    }

    setInterval(blinkBot, 3400);

    if (botStage) {
      botStage.addEventListener('click', () => {
        blinkBot();
        botStage.classList.add('is-waving');
        setTimeout(() => botStage.classList.remove('is-waving'), 1400);
      });
    }
  }

  async function triggerAdminRelaunch(targetView) {
    const a = api();
    if (!a) return;
    const res = await a.relaunch_as_admin(targetView || state.currentView || 'endpoint');
    if (res.ok && res.already_admin) {
      showToast('NetGit is already running with Administrator privileges.');
    } else if (res.ok && res.launched) {
      showToast('Opening elevated NetGit session…');
    } else {
      showToast(res.error || 'Elevation was not started.');
    }
  }

  function formatAiBodyHtml(text) {
    return String(text || '').split('\n').map((raw) => {
      const line = raw.trimEnd();
      if (!line.trim()) return '<div style="height:4px;"></div>';
      if (line.startsWith('===') && line.endsWith('===')) {
        return `<div style="font-weight:800; color:var(--violet-soft); margin:2px 0;">${esc(line)}</div>`;
      }
      if (/^(•|-|\d+\.)\s+/.test(line.trim())) {
        return `<div style="padding-left:8px;">${esc(line.trim())}</div>`;
      }
      return `<div>${esc(line)}</div>`;
    }).join('');
  }

  function appendAiMessage(role, speaker, text, extraNote = '') {
    const log = $('ai-log');
    const msg = document.createElement('div');
    if (role === 'you') {
      msg.style.cssText = 'background:rgba(147,51,234,0.20); border:1px solid rgba(168,85,247,0.38); padding:9px 12px; border-radius:14px; align-self:flex-end; max-width:82%; white-space:pre-wrap;';
      msg.textContent = text;
    } else if (role === 'error') {
      msg.style.cssText = 'background:var(--fail-bg); border:1px solid var(--fail-border); color:var(--fail-color); padding:10px 12px; border-radius:14px; max-width:90%; white-space:pre-wrap;';
      msg.textContent = text;
    } else {
      msg.style.cssText = 'background:var(--surface-card); border:1px solid rgba(255,255,255,0.06); padding:10px 12px; border-radius:14px; max-width:92%;';
      msg.innerHTML = `<div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:5px;">` +
        `<span style="font-size:11px; color:var(--violet-soft); font-weight:700;">${esc(speaker)}</span>` +
        `<button type="button" class="btn-skeuo ai-copy-msg-btn" style="padding:2px 8px; font-size:10px;">Copy</button></div>` +
        `<div class="ai-reply-body">${formatAiBodyHtml(text)}</div>` +
        (extraNote ? `<div class="mono" style="margin-top:6px; font-size:10.5px; color:var(--text-secondary);">${esc(extraNote)}</div>` : '');
      msg.querySelector('.ai-copy-msg-btn').addEventListener('click', () => copyText(text, 'Answer copied.'));
    }
    log.appendChild(msg);
    log.scrollTop = log.scrollHeight;
  }

  function renderAiPrompts() {
    const holder = $('ai-chips');
    if (!holder) return;
    const qaMap = (state.app && state.app.ai && state.app.ai.quick_actions) || {};
    const quickList = qaMap[state.lang] || qaMap.en || [];
    const prompts = quickList.length
      ? quickList.map((item) => ({ label: item.label, prompt: item.prompt }))
      : [
          { label: 'Diagnose Slow Network', prompt: 'Why is my internet slow?' },
          { label: 'Explain Top Issues', prompt: "What's wrong with my network?" },
          { label: 'Summarize Topology Devices', prompt: 'Summarize discovered topology devices' },
          { label: 'Prepare IT Support Ticket', prompt: 'Prepare an IT Support ticket summary' },
          { label: 'Endpoint Security Posture', prompt: 'Check endpoint security posture' },
        ];
    if (state.app && state.app.report) {
      const bad = (state.app.report.results || []).filter((r) => r.status === 'FAIL' || r.status === 'WARN').slice(0, 1);
      bad.forEach((b) => prompts.unshift({ label: `Explain: ${b.title}`, prompt: `Explain: ${b.title}` }));
    }
    holder.innerHTML = prompts.slice(0, 6).map((q) =>
      `<button type="button" class="btn-skeuo ai-chip" data-q="${esc(q.prompt)}" style="padding:5px 10px; font-size:11px;">${esc(q.label)}</button>`
    ).join('');
    holder.querySelectorAll('.ai-chip').forEach((c) => {
      c.addEventListener('click', () => askAi(c.dataset.q));
    });
  }

  async function askAi(question) {
    const q = (question || '').trim();
    if (!q) return;
    const a = api();
    if (!a) return;
    appendAiMessage('you', 'You', q);
    const botStage = $('bot-stage');
    if (botStage && !isReducedMotion()) botStage.classList.add('is-waving');

    const log = $('ai-log');
    const thinkingEl = document.createElement('div');
    thinkingEl.style.cssText = 'background:var(--surface-card); border:1px solid rgba(168,85,247,0.28); padding:9px 12px; border-radius:14px; max-width:85%; font-size:11.5px; color:var(--text-secondary); display:flex; align-items:center;';
    thinkingEl.innerHTML = `<span>${esc(tr('aiThinking'))}</span><span class="ai-typing-dots"><span></span><span></span><span></span></span>`;
    log.appendChild(thinkingEl);
    log.scrollTop = log.scrollHeight;

    try {
      const res = await a.ai_ask(q, state.aiMode, state.lang);
      thinkingEl.remove();
      if (!res.ok) {
        appendAiMessage('error', 'Error', res.error || 'Unable to answer.');
        if (res.needs_setup) showAiTab('settings');
        return;
      }
      if (res.pending) {
        $('ai-send-btn').disabled = true;
        showToast('Sending redacted prompt to Cloud AI…');
        return;
      }
      appendAiMessage('bot', res.speaker || 'NetGit (offline)', res.text, res.redactions || '');
    } catch (err) {
      thinkingEl.remove();
      appendAiMessage('error', 'Error', String(err));
    } finally {
      if (botStage) setTimeout(() => botStage.classList.remove('is-waving'), 900);
    }
  }

  async function prepareItTicket() {
    const a = api();
    if (!a) return;
    const res = await a.prepare_it_ticket(state.lang);
    if (!res.ok || !res.text) return;
    navigateTo('assistant');
    appendAiMessage('bot', state.lang === 'ml' ? 'IT സപ്പോർട്ട് ടിക്കറ്റ്' : 'IT Support Ticket', res.text);
    copyText(res.text, 'IT Support ticket summary copied.');
  }

  function showAiTab(tab) {
    const isChat = tab === 'chat';
    $('ai-chat-panel').style.display = isChat ? 'grid' : 'none';
    $('ai-settings-panel').style.display = isChat ? 'none' : 'flex';
    $('ai-tab-chat').className = isChat ? 'btn-violet' : 'btn-skeuo';
    $('ai-tab-settings').className = isChat ? 'btn-skeuo' : 'btn-violet';
  }

  function hydrateAiSettings(aiState) {
    if (!aiState) return;
    $('ai-privacy-notice').textContent = aiState.privacy_notice || '';
    const sel = $('ai-provider-sel');
    sel.innerHTML = Object.entries(aiState.providers || {}).map(([k, v]) =>
      `<option value="${esc(k)}">${esc(v.label)}</option>`
    ).join('');
    const s = aiState.settings || {};
    sel.value = s.ai_provider || 'gemini';
    $('ai-model-inp').value = s.ai_model || '';
    $('ai-endpoint-inp').value = s.ai_endpoint || '';
    $('ai-key-inp').value = '';
    $('ai-key-inp').placeholder = s.has_key ? 'Saved (encrypted). Type to replace.' : 'Paste your own API key';
    $('ai-notice-cb').checked = Boolean(s.ai_notice_ack);
    if ($('ai-restore-cb')) $('ai-restore-cb').checked = s.ai_restore !== false;
    $('ai-enable-cb').checked = Boolean(s.ai_cloud);
  }

  // ---------------------------------------------------------------------------
  // View 7: Nmap Scanner
  // ---------------------------------------------------------------------------
  async function initNmap() {
    const a = api();
    if (!a) return;
    const res = await a.nmap_detect();
    state.nmapLoaded = true;
    $('nmap-guide').style.display = res.installed ? 'none' : 'flex';
    $('nmap-install-cmd').textContent = res.install_command || '';
    if (!res.installed) {
      $('nmap-guide').dataset.url = res.download_url || '';
    }
    const sel = $('nmap-profile-sel');
    sel.innerHTML = (res.profiles || []).map((p) => `<option value="${esc(p.key)}" data-desc="${esc(p.description)}">${esc(p.label)}</option>`).join('');
    sel.dispatchEvent(new Event('change'));
    if (!$('nmap-target-inp').value.trim()) {
      $('nmap-target-inp').value = res.subnet || '192.168.1.0/24';
    }
    $('nmap-run-btn').disabled = !res.installed;
  }

  function renderNmapOutcome(data) {
    $('nmap-run-btn').disabled = false;
    $('nmap-stop-btn').disabled = true;
    $('nmap-bar').style.width = '100%';
    state.nmapLastOutcome = data || null;
    state.nmapLastHosts = (data && data.hosts) || [];
    const con = $('nmap-console');
    if (data.cancelled) {
      $('nmap-status').textContent = `Cancelled after ${data.duration_s} s.`;
      return;
    }
    if (data.error && (!data.hosts || !data.hosts.length)) {
      $('nmap-status').textContent = `Nmap error: ${data.error}`;
      if (data.command && con) { con.style.display = 'block'; con.textContent = `Command: ${data.command}`; }
      if ($('nmap-priv-banner')) {
        const showPriv = Boolean(data.needs_admin || data.admin_hint);
        $('nmap-priv-banner').style.display = showPriv ? 'flex' : 'none';
        if (showPriv && $('nmap-priv-msg')) $('nmap-priv-msg').textContent = data.admin_hint || data.error;
      }
      return;
    }
    if ($('nmap-priv-banner')) {
      const showPriv = Boolean(data.needs_admin || data.admin_hint);
      $('nmap-priv-banner').style.display = showPriv ? 'flex' : 'none';
      if (showPriv && $('nmap-priv-msg')) $('nmap-priv-msg').textContent = data.admin_hint || '';
    }
    $('nmap-status').textContent = `${data.summary || 'Complete'} (${data.duration_s} s)`;
    const hasHosts = Boolean(data.hosts && data.hosts.length);
    $('nmap-csv-btn').disabled = !hasHosts;
    if ($('nmap-copy-csv-btn')) $('nmap-copy-csv-btn').disabled = !hasHosts;

    const baseConsole = [
      data.command ? `Command: ${data.command}` : '',
      data.warnings ? `Warnings: ${data.warnings}` : '',
      hasHosts ? 'Tip: Click any host or port row above to view full NSE script output.' : '',
    ].filter(Boolean).join('\n');
    if (con) {
      con.style.display = baseConsole ? 'block' : 'none';
      con.textContent = baseConsole;
    }

    const wrap = $('nmap-results-wrap');
    if (!hasHosts) {
      wrap.innerHTML = '<div style="padding:12px; font-size:12px; color:var(--text-secondary);">No live hosts responded.</div>';
      return;
    }
    wrap.innerHTML = `
      <table class="data-table">
        <thead><tr><th>Host / Port</th><th>State</th><th>Service</th><th>Version / Scripts</th></tr></thead>
        <tbody>
          ${data.hosts.flatMap((h, hIdx) => {
            const hScripts = (h.scripts || []).length ? ` [${h.scripts.length} script(s)]` : '';
            const headRow = `<tr class="nmap-row" data-hidx="${hIdx}" style="background:rgba(139,92,246,0.08); cursor:pointer;">
              <td class="mono"><strong>${esc(h.address)}</strong> ${h.hostname ? `(${esc(h.hostname)})` : ''}</td>
              <td><span class="status-pill ${h.vulnerable ? 'pill-fail' : 'pill-pass'}">${esc(h.state)}</span></td>
              <td>${esc(h.vendor || h.mac || '–')}</td>
              <td>${esc(h.os_guess || '')}${esc(hScripts)}</td>
            </tr>`;
            const portRows = (h.ports || []).map((p, pIdx) => {
              const pScripts = (p.scripts || []).length ? ` · ${(p.scripts || []).length} script(s)` : '';
              return `<tr class="nmap-row" data-hidx="${hIdx}" data-pidx="${pIdx}" style="cursor:pointer;">
                <td class="mono" style="padding-left:24px;">${esc(p.number)}/${esc(p.protocol)}</td>
                <td><span class="status-pill ${p.vulnerable ? 'pill-fail' : 'pill-info'}">${esc(p.state)}</span></td>
                <td>${esc(p.service || '–')}</td>
                <td class="mono">${esc(p.version || '')}${esc(pScripts)}</td>
              </tr>`;
            });
            return [headRow, ...portRows];
          }).join('')}
        </tbody>
      </table>
    `;

    wrap.querySelectorAll('.nmap-row').forEach((row) => {
      row.addEventListener('click', () => {
        const h = state.nmapLastHosts[Number(row.dataset.hidx)];
        if (!h || !con) return;
        const lines = [];
        if (data.command) lines.push(`Command: ${data.command}`);
        if (data.warnings) lines.push(`Warnings: ${data.warnings}`);
        lines.push('');
        if (row.dataset.pidx !== undefined) {
          const p = (h.ports || [])[Number(row.dataset.pidx)];
          if (p) {
            lines.push(`Port ${p.number}/${p.protocol} on ${h.address}: ${p.state} (${p.service || 'unknown'} ${p.version || ''})`);
            (p.scripts || []).forEach((s) => lines.push(`[${s.id}]\n${s.output}`));
            if (!(p.scripts || []).length) lines.push('(No NSE script output on this port.)');
          }
        } else {
          lines.push(`Host ${h.address}${h.hostname ? ` (${h.hostname})` : ''} — ${h.state}`);
          if (h.os_guess) lines.push(`OS guess: ${h.os_guess}`);
          (h.scripts || []).forEach((s) => lines.push(`[${s.id}]\n${s.output}`));
          if (!(h.scripts || []).length) lines.push('(Click a port row or run Host/Vuln scan for host scripts.)');
        }
        con.style.display = 'block';
        con.textContent = lines.join('\n');
      });
    });
  }

  // ---------------------------------------------------------------------------
  // View 8: Wireshark / TShark
  // ---------------------------------------------------------------------------
  async function initWireshark() {
    const a = api();
    if (!a) return;
    const res = await a.ws_detect();
    state.wsLoaded = true;
    $('ws-guide').style.display = res.installed ? 'none' : 'flex';
    $('ws-install-cmd').textContent = res.install_command || '';
    $('ws-guide').dataset.url = res.download_url || '';

    const fsel = $('ws-filter-sel');
    fsel.innerHTML = (res.filters || []).map((f) => `<option value="${esc(f.key)}" data-hint="${esc(f.hint)}">${esc(f.label)}</option>`).join('');
    fsel.dispatchEvent(new Event('change'));

    const dsel = $('ws-duration-sel');
    dsel.innerHTML = (res.durations || [10, 30, 60]).map((s) => `<option value="${s}">${s} s</option>`).join('');

    $('ws-start-btn').disabled = !res.installed;
    if (res.installed) await refreshWsInterfaces();
  }

  async function refreshWsInterfaces() {
    const a = api();
    if (!a) return;
    const sel = $('ws-iface-sel');
    sel.innerHTML = '<option value="">Detecting interfaces…</option>';
    const res = await a.ws_interfaces();
    if ($('ws-priv-banner')) {
      const showPriv = Boolean(res.needs_admin || res.admin_hint);
      $('ws-priv-banner').style.display = showPriv ? 'flex' : 'none';
      if (showPriv && $('ws-priv-msg')) $('ws-priv-msg').textContent = res.admin_hint || res.error || '';
    }
    if (!res.ok || !res.interfaces.length) {
      sel.innerHTML = `<option value="">${esc(res.error || 'No interfaces found')}</option>`;
      return;
    }
    sel.innerHTML = res.interfaces.map((i) => `<option value="${esc(i.device)}">${esc(i.label)}</option>`).join('');
    if (res.recommended_device) sel.value = res.recommended_device;
  }

  function renderWsDone(data) {
    $('ws-start-btn').disabled = false;
    $('ws-stop-btn').disabled = true;
    $('ws-bar').style.width = '100%';
    if ($('ws-priv-banner')) {
      const showPriv = Boolean(data.needs_admin || data.admin_hint);
      $('ws-priv-banner').style.display = showPriv ? 'flex' : 'none';
      if (showPriv && $('ws-priv-msg')) $('ws-priv-msg').textContent = data.admin_hint || data.error || '';
    }
    if (data.error) {
      $('ws-status').textContent = data.error;
      return;
    }
    if (data.cancelled) {
      $('ws-status').textContent = 'Capture cancelled.';
      return;
    }
    $('ws-status').textContent = data.headline || 'Capture decoded.';
    const hasFile = Boolean(data.path);
    $('ws-open-btn').disabled = !hasFile;
    $('ws-save-btn').disabled = !hasFile;
    $('ws-del-btn').disabled = !hasFile;

    const holder = $('ws-insights');
    holder.innerHTML = (data.insights || []).map((r) => `
      <div class="skeuo-well" style="padding:10px 12px;">
        <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
          <span class="status-pill ${statusClass(r.status)}">${esc(r.status)}</span>
          <strong style="font-size:12.5px; color:#FFFFFF;">${esc(r.title)}</strong>
        </div>
        <div style="font-size:12px; color:var(--text-secondary); margin-top:4px;">${esc(r.summary)}</div>
        ${(r.details || []).map((d) => `<div class="mono" style="font-size:11px; color:var(--text-muted); margin-top:3px;">• ${esc(d)}</div>`).join('')}
        ${r.recommendation ? `<div style="font-size:11.5px; color:var(--text-primary); margin-top:6px;"><strong style="color:var(--violet-soft);">Next:</strong> ${esc(r.recommendation)}</div>` : ''}
        ${r.fix_command ? `
          <div class="cmd-box mono" style="margin-top:8px; padding:6px 10px; background:rgba(0,0,0,0.28); border-radius:8px;">
            <span>Wireshark filter: ${esc(r.fix_command)}</span>
            <button type="button" class="btn-skeuo ws-copy-filter-btn" data-filter="${esc(r.fix_command)}" style="padding:4px 9px; font-size:10.5px;">Copy Filter</button>
          </div>` : ''}
      </div>
    `).join('');
    holder.querySelectorAll('.ws-copy-filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.filter, 'Wireshark display filter copied.'));
    });
  }

  // ---------------------------------------------------------------------------
  // View 9: API Connectors
  // ---------------------------------------------------------------------------
  function hydrateConnectors(conn) {
    if (!conn) return;
    if (state.app) state.app.connectors = conn;
    const hasReport = Boolean(state.app && state.app.report);
    $('conn-abuse-inp').placeholder = conn.has_abuseipdb ? 'Saved (encrypted). Type to replace.' : 'Paste your AbuseIPDB API key';
    $('conn-vt-inp').placeholder = conn.has_virustotal ? 'Saved (encrypted). Type to replace.' : 'Paste your VirusTotal API key';
    $('conn-wh-inp').placeholder = conn.has_webhook ? `Saved (${conn.webhook_kind || 'webhook'}). Type to replace.` : 'hooks.slack.com/services/... (HTTPS)';
    $('conn-alert-auto').checked = Boolean(conn.alert_auto);
    $('conn-alert-anon').checked = Boolean(conn.alert_anonymize);
    $('conn-supa-url').value = conn.supabase_url || '';
    $('conn-supa-key').placeholder = conn.has_supabase_key ? 'Saved (encrypted). Type to replace.' : 'sb_publishable_... or anon JWT';
    $('conn-sync-auto').checked = Boolean(conn.sync_auto);
    $('conn-sync-anon').checked = Boolean(conn.sync_anonymize);
    $('conn-supa-sql').textContent = conn.supabase_sql || '';
    const hasSync = Boolean(conn.supabase_url && conn.has_supabase_key);
    if ($('conn-threats-check')) $('conn-threats-check').disabled = !(conn.has_abuseipdb || conn.has_virustotal);
    if ($('conn-alert-test')) $('conn-alert-test').disabled = !conn.has_webhook;
    if ($('conn-alert-send')) $('conn-alert-send').disabled = !(conn.has_webhook && hasReport);
    if ($('conn-sync-test')) $('conn-sync-test').disabled = !hasSync;
    if ($('conn-sync-send')) $('conn-sync-send').disabled = !(hasSync && hasReport);
  }

  // ---------------------------------------------------------------------------
  // View 10: Export & Verifier
  // ---------------------------------------------------------------------------
  function epSeverityClass(sev) {
    const s = String(sev || '').toUpperCase();
    if (s === 'CRITICAL' || s === 'HIGH') return 'pill-fail';
    if (s === 'MEDIUM') return 'pill-warn';
    if (s === 'LOW') return 'pill-violet';
    return 'pill-pass';
  }

  function renderEndpointFindingsMain() {
    const box = $('ep-main-findings');
    const res = state.epOutcome;
    if (!box || !res) return;
    const findings = (res.findings || []).filter((f) => {
      if (state.epSevFilter !== 'ALL' && String(f.severity || '').toUpperCase() !== state.epSevFilter) return false;
      if (!state.epSearch) return true;
      const q = state.epSearch.toLowerCase();
      return `${f.id || ''} ${f.title || ''} ${f.description || ''} ${f.recommendation || ''} ${f.poc_text || ''}`.toLowerCase().includes(q);
    });
    if (!findings.length) {
      box.innerHTML = `<div class="skeuo-well" style="padding:14px; font-size:12px; color:${res.ok && !(res.findings || []).length ? 'var(--pass-color)' : 'var(--text-secondary)'};">
        ${res.ok && !(res.findings || []).length ? 'All checked items passed cleanly — zero issues reported.' : 'No findings match the current severity or search filter.'}
      </div>`;
      return;
    }
    box.innerHTML = findings.map((f) => `
      <details class="skeuo-well" style="padding:12px 14px;" ${f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'open' : ''}>
        <summary style="cursor:pointer; display:flex; align-items:center; justify-content:space-between; gap:10px;">
          <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
            <span class="mono" style="font-size:11px; color:var(--text-muted);">${esc(f.id || '')}</span>
            <span class="status-pill ${epSeverityClass(f.severity)}">${esc(f.severity || 'INFO')}</span>
            <strong style="color:#FFFFFF; font-size:13px;">${esc(f.title || 'Finding')}</strong>
          </div>
          <span class="mono" style="font-size:10.5px; color:var(--violet-soft);">${esc(f.poc_id || '')}</span>
        </summary>
        <div style="margin-top:10px; font-size:12px; color:var(--text-secondary); line-height:1.5;">
          <div>${esc(f.description || '')}</div>
          ${f.recommendation ? `<div style="margin-top:8px; color:#FFFFFF;"><strong style="color:var(--violet-soft);">Recommendation:</strong> ${esc(f.recommendation)}</div>` : ''}
          ${f.poc_text ? `<pre class="mono" style="margin-top:8px; padding:10px; background:#0D0E12; border-radius:10px; color:#DDD6FE; font-size:11px; overflow-x:auto;">${esc(f.poc_text)}</pre>` : ''}
        </div>
      </details>
    `).join('');
  }

  function applyEpOutcomeMain(res) {
    if (!res) return;
    state.epOutcome = res;
    if ($('ep-main-start-btn')) $('ep-main-start-btn').disabled = false;
    if ($('ep-main-cancel-btn')) $('ep-main-cancel-btn').disabled = true;
    if ($('ep-main-bar')) $('ep-main-bar').style.width = res.ok ? '100%' : '0%';

    const sc = res.severity_counts || {};
    const crit = sc.critical ?? (res.findings || []).filter((f) => f.severity === 'CRITICAL').length;
    const high = sc.high ?? (res.findings || []).filter((f) => f.severity === 'HIGH').length;
    const med = sc.medium ?? (res.findings || []).filter((f) => f.severity === 'MEDIUM').length;
    const low = sc.low ?? (res.findings || []).filter((f) => f.severity === 'LOW').length;
    if ($('ep-main-cnt-critical')) $('ep-main-cnt-critical').textContent = String(crit);
    if ($('ep-main-cnt-high')) $('ep-main-cnt-high').textContent = String(high);
    if ($('ep-main-cnt-medium')) $('ep-main-cnt-medium').textContent = String(med);
    if ($('ep-main-cnt-low')) $('ep-main-cnt-low').textContent = String(low);
    if ($('ep-main-cnt-good')) $('ep-main-cnt-good').textContent = String(res.good || 0);
    if ($('ep-main-cnt-not')) $('ep-main-cnt-not').textContent = String(res.not_checked || 0);

    if ($('ep-main-open-html-btn')) $('ep-main-open-html-btn').disabled = !res.html_path;
    if ($('ep-main-open-pdf-btn')) $('ep-main-open-pdf-btn').disabled = !res.pdf_path;
    if ($('ep-main-open-xml-btn')) $('ep-main-open-xml-btn').disabled = !res.ok && !(res.findings || []).length;
    if ($('ep-main-view-xml-btn')) $('ep-main-view-xml-btn').disabled = !res.ok && !(res.findings || []).length;
    if ($('ep-main-open-dir-btn')) $('ep-main-open-dir-btn').disabled = !res.report_dir;

    if ($('ep-main-tally')) $('ep-main-tally').textContent = `${res.checks_done || 0} / ${res.checks_total || 0} checks`;
    if ($('ep-main-status')) {
      if (res.cancelled) $('ep-main-status').textContent = 'Endpoint Security scan cancelled.';
      else if (!res.ok) $('ep-main-status').textContent = res.error || 'Endpoint Security scan did not finish.';
      else if (res.posture_only) $('ep-main-status').textContent = `Read-only posture audit done (${res.duration_s || 0}s): GOOD ${res.good || 0}, BAD ${res.bad || 0}, NOT CHECKED ${res.not_checked || 0}`;
      else $('ep-main-status').textContent = `Done (${res.duration_s || 0}s): GOOD ${res.good || 0}, BAD ${res.bad || 0}, NOT CHECKED ${res.not_checked || 0}`;
    }
    if ($('ep-main-summary') && res.ok) {
      $('ep-main-summary').textContent = res.posture_only
        ? `Standard-user read-only posture summary: Critical ${crit} · High ${high} · Medium ${med} · Low ${low} · Restart as Administrator to run all 65 EndpointCheck.ps1 checks.`
        : `Findings: Critical ${crit} · High ${high} · Medium ${med} · Low ${low} · Reports ready (HTML / PDF / XML).`;
    }
    if ($('ep-main-admin-banner')) {
      const needAdm = Boolean(res.needs_admin || (state.app && state.app.is_admin === false));
      $('ep-main-admin-banner').style.display = needAdm ? 'flex' : 'none';
      if (needAdm && $('ep-main-admin-msg')) {
        $('ep-main-admin-msg').textContent = res.posture_only
          ? 'Standard-user posture checks finished cleanly. For all 65 Windows hardening checks (EndpointCheck.ps1), click Restart as Administrator.'
          : (res.error || 'Run in Background executes safe read-only posture checks. For all 65 Windows hardening checks, click Restart as Administrator.');
      }
    }

    const dev = res.device || {};
    const devEl = $('ep-main-device');
    if (devEl) {
      const parts = [
        dev.hostname ? `Host: ${dev.hostname}` : '',
        dev.ip_address && dev.ip_address !== '-' ? `IP: ${dev.ip_address}` : '',
        dev.os ? `OS: ${dev.os}` : '',
        dev.model ? `Model: ${dev.model}` : '',
        dev.issues_summary ? `Summary: ${dev.issues_summary}` : '',
      ].filter(Boolean);
      devEl.style.display = parts.length ? 'block' : 'none';
      devEl.textContent = parts.join('  •  ');
    }

    const ncItems = res.not_checked_items || [];
    const ncBox = $('ep-main-not-checked-box');
    if (ncBox && $('ep-main-not-checked')) {
      ncBox.style.display = ncItems.length ? 'block' : 'none';
      $('ep-main-not-checked-count').textContent = String(ncItems.length);
      $('ep-main-not-checked').innerHTML = ncItems.map((it) => `
        <div class="skeuo-well" style="padding:8px 11px; font-size:11.5px; display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap;">
          <strong style="color:#FFFFFF;">${esc(it.title || it.id || 'Check')}</strong>
          <span class="mono" style="color:var(--text-muted);">${esc(it.reason || 'Skipped or requires elevated permissions')}</span>
        </div>
      `).join('');
    }
    renderEndpointFindingsMain();
  }

  async function refreshExportPreview() {
    const a = api();
    if (!a) return;
    const anon = $('export-anon-cb').checked;
    const inclRem = $('export-remediation-cb') ? $('export-remediation-cb').checked : state.scanIncludeRemediation;
    const pill = $('dash-privacy-pill');
    const pval = $('dash-privacy-val');
    if (pill && pval) {
      pill.textContent = anon ? 'ENABLED' : 'RAW';
      pill.className = `status-pill ${anon ? 'pill-pass' : 'pill-warn'}`;
      pval.textContent = anon ? 'Anonymized' : 'Unmasked';
    }
    const res = await a.preview_export(anon, inclRem);
    $('export-preview').textContent = res.text || '';
    document.querySelectorAll('.export-btn').forEach((b) => { b.disabled = !res.has_report; });
    $('export-copy-btn').disabled = !res.has_report;
  }

  // ---------------------------------------------------------------------------
  // Backend Event Dispatcher
  // ---------------------------------------------------------------------------
  window.__netgitEvent = (msg) => {
    if (!msg || !msg.event) return;
    const d = msg.data || {};
    switch (msg.event) {
      case 'context_updated':
        applySnapshot(d.snapshot);
        break;
      case 'scan_started':
        state.scanning = true;
        break;
      case 'scan_progress': {
        const pct = Math.round((d.done / Math.max(1, d.total)) * 100);
        const c = d.counts || {};
        updateScanRing(
          pct, 'running', `Checking ${d.label || '…'}`,
          c.PASS || 0, c.WARN || 0, c.FAIL || 0, d.done || 0, d.total || 0, d.elapsed_s || 0, c.SKIP || 0
        );
        if (d.result) {
          state.streamedResults.push(d.result);
          if (d.result.status === 'FAIL') state.expandedCards.add(d.result.check_id);
          renderFindings();
        }
        break;
      }
      case 'scan_done': {
        state.scanning = false;
        stopScanClock();
        $('run-scan-btn').disabled = false;
        $('topbar-scan-btn').disabled = false;
        if ($('topo-run-scan-btn')) $('topo-run-scan-btn').disabled = false;
        if ($('dash-run-scan-btn')) $('dash-run-scan-btn').disabled = false;
        $('cancel-scan-btn').disabled = true;
        if (state.app) state.app.report = d.report;
        applySnapshot(d.snapshot);
        const c = d.report.counts || {};
        const total = (d.report.results || []).length;
        const head = `${d.report.cancelled ? 'Cancelled (partial)' : 'Scan complete'} — ${c.PASS || 0} pass, ${c.WARN || 0} warn, ${c.FAIL || 0} fail`;
        updateScanRing(100, d.report.cancelled ? 'partial' : 'done', head, c.PASS || 0, c.WARN || 0, c.FAIL || 0, total, total, d.report.duration_s || 0, c.SKIP || 0);
        state.expandedCards.clear();
        (d.report.results || []).forEach((r) => { if (r.status === 'FAIL') state.expandedCards.add(r.check_id); });
        renderRootBanner(d.report);
        renderScanTopoSummary(d.report);
        renderFindings();
        renderDashboardReport(d.report);
        renderAiPrompts();
        if (state.app && state.app.connectors) hydrateConnectors(state.app.connectors);
        if (state.currentView === 'export') refreshExportPreview();
        if (state.scanAutoTopo && state.currentView === 'topology' && d.report.topology) refreshTopology(false);
        showToast('Diagnostic scan complete.');
        break;
      }
      case 'scan_error':
        state.scanning = false;
        stopScanClock();
        $('run-scan-btn').disabled = false;
        $('topbar-scan-btn').disabled = false;
        if ($('topo-run-scan-btn')) $('topo-run-scan-btn').disabled = false;
        if ($('dash-run-scan-btn')) $('dash-run-scan-btn').disabled = false;
        $('cancel-scan-btn').disabled = true;
        updateScanRing(0, 'error', `Scan failed: ${d.error || 'error'}`, 0, 0, 0, 0, 0, 0, 0);
        showToast(d.error || 'Scan failed.');
        break;
      case 'watch_sample':
        renderWatchSample(d);
        break;
      case 'watch_stopped':
        state.watchRunning = false;
        $('watch-toggle-btn').textContent = 'Start Watch';
        $('watch-targets-input').disabled = false;
        $('watch-interval-select').disabled = false;
        document.querySelectorAll('.watch-card-badge').forEach((b) => {
          b.textContent = 'STOPPED';
          b.className = 'status-pill watch-card-badge pill-info';
        });
        $('watch-verdict').textContent = 'Watch stopped. Showing last collected telemetry.';
        $('watch-verdict').style.color = 'var(--text-secondary)';
        break;
      case 'ai_answer':
        $('ai-send-btn').disabled = false;
        if (d.ok) appendAiMessage('bot', d.speaker || 'NetGit Cloud', d.text, d.redactions || '');
        else appendAiMessage('error', 'Cloud AI', d.error || 'Request failed.');
        break;
      case 'nmap_progress':
        $('nmap-bar').style.width = `${Math.min(100, Math.max(0, d.percent || 0))}%`;
        $('nmap-status').textContent = `Running: ${d.task || 'scan'} (${Math.round(d.percent || 0)}%) · ${d.elapsed_s || 0} s`;
        break;
      case 'nmap_done':
        renderNmapOutcome(d);
        break;
      case 'ws_tick':
        $('ws-bar').style.width = `${Math.min(100, Math.round((d.elapsed_s / Math.max(1, d.duration_s)) * 100))}%`;
        $('ws-status').textContent = `Capturing packets… ${d.elapsed_s}s / ${d.duration_s}s`;
        break;
      case 'ws_analysing':
        $('ws-bar').style.width = '100%';
        $('ws-status').textContent = 'Decoding and analysing captured packets…';
        break;
      case 'ws_done':
        renderWsDone(d);
        break;
      case 'connector_status': {
        const map = { threats: 'conn-threats-status', alerts: 'conn-alerts-status', sync: 'conn-sync-status' };
        const el = $(map[d.section]);
        if (el) {
          el.textContent = d.message || '';
          el.style.color = d.ok === false ? 'var(--fail-color)' : 'var(--pass-color)';
        }
        break;
      }
      case 'connector_peers_done': {
        $('conn-threats-check').disabled = false;
        $('conn-threats-cancel').disabled = true;
        $('conn-threats-status').textContent = d.message || '';
        const box = $('conn-threats-results');
        box.innerHTML = (d.results || []).map((r) => `
          <div class="skeuo-well" style="padding:10px 12px; display:flex; flex-direction:column; gap:4px;">
            <div>
              <span class="status-pill ${statusClass(r.status)}" style="margin-right:8px;">${esc(r.status)}</span>
              <strong class="mono">${esc(r.title)}</strong> — <span style="color:var(--text-secondary);">${esc(r.summary)}</span>
            </div>
            ${(r.details || []).map((line) => `<div class="mono" style="font-size:11px; color:var(--text-muted);">• ${esc(line)}</div>`).join('')}
            ${r.recommendation ? `<div style="font-size:11.5px; color:var(--text-primary);"><strong style="color:var(--violet-soft);">Next:</strong> ${esc(r.recommendation)}</div>` : ''}
            ${r.fix_command ? `<div class="cmd-box mono" style="padding:5px 8px; margin-top:4px;"><span>${esc(r.fix_command)}</span><button type="button" class="btn-skeuo threat-copy-btn" data-cmd="${esc(r.fix_command)}" style="padding:3px 8px; font-size:10px;">Copy Command</button></div>` : ''}
          </div>
        `).join('');
        box.querySelectorAll('.threat-copy-btn').forEach((b) => b.addEventListener('click', () => copyText(b.dataset.cmd, 'Command copied.')));
        break;
      }
      case 'update_status': {
        const st = $('footer-update-state');
        if (d.update) {
          st.textContent = `v${d.update.version} out`;
          st.style.color = 'var(--violet-soft)';
          $('update-banner').dataset.url = d.update.url;
          $('update-banner-text').textContent = `NetGit v${d.update.version} is available on GitHub Releases.`;
          $('update-banner').classList.add('show');
        } else if (d.error) {
          st.textContent = 'Check failed';
          st.style.color = 'var(--warn-color)';
          if (d.manual) showToast(`Update check: ${d.error}`);
        } else {
          st.textContent = 'Up to date';
          st.style.color = 'var(--pass-color)';
          if (d.manual) showToast(`NetGit v${state.app ? state.app.version : '5.2.7'} is up to date.`);
        }
        break;
      }
      case 'ep_started':
        if ($('ep-main-start-btn')) $('ep-main-start-btn').disabled = true;
        if ($('ep-main-cancel-btn')) $('ep-main-cancel-btn').disabled = false;
        if ($('ep-main-bar')) $('ep-main-bar').style.width = '3%';
        if ($('ep-main-status')) $('ep-main-status').textContent = 'Running Endpoint Security checks in background...';
        if ($('ep-main-tally')) $('ep-main-tally').textContent = `0 / ${d.total || 65} checks`;
        break;
      case 'ep_progress':
        if ($('ep-main-bar')) $('ep-main-bar').style.width = `${Math.max(2, Math.min(99, d.percent || 0))}%`;
        if ($('ep-main-status')) $('ep-main-status').textContent = d.current || 'Checking...';
        if ($('ep-main-tally')) $('ep-main-tally').textContent = `${d.done || 0} / ${d.total || 65} checks (${d.elapsed_s || 0}s)`;
        break;
      case 'ep_done':
        applyEpOutcomeMain(d);
        if (d.ok) showToast('Endpoint Security background scan complete.');
        break;
      case 'verify_progress':
        $('sha-badge').textContent = 'WORKING';
        $('verify-msg').style.display = 'flex';
        $('verify-verdict-text').textContent = d.status || 'Hashing…';
        break;
      case 'verify_done':
        if ($('sha-check-btn')) $('sha-check-btn').disabled = false;
        if ($('verify-choose-btn')) $('verify-choose-btn').disabled = false;
        $('verify-msg').style.display = 'flex';
        if (!d.ok) {
          $('sha-badge').className = 'status-pill pill-fail mono';
          $('sha-badge').textContent = 'ERROR';
          $('verify-verdict-text').textContent = d.error || 'Verification failed.';
          $('verify-digest-text').textContent = '';
          break;
        }
        $('sha-badge').className = `status-pill ${d.verified ? 'pill-pass' : d.status === 'mismatch' ? 'pill-fail' : 'pill-warn'} mono`;
        $('sha-badge').textContent = d.verified ? 'VERIFIED' : d.status === 'mismatch' ? 'MISMATCH' : 'NOT VERIFIED';
        $('verify-verdict-text').textContent = d.message || '';
        $('verify-digest-text').textContent = `Computed SHA-256: ${d.actual || ''}${d.expected ? `\nExpected SHA-256: ${d.expected}` : ''}`;
        break;
      default:
        break;
    }
  };

  // ---------------------------------------------------------------------------
  // Event Wiring & Bootstrap
  // ---------------------------------------------------------------------------
  function applySidebarWidth(px, persist = true) {
    const winW = window.innerWidth || 1360;
    const maxW = Math.max(220, Math.min(360, Math.floor(winW * 0.34)));
    const minW = 188;
    const clamped = Math.max(minW, Math.min(maxW, Math.round(px)));
    const scale = Math.max(0.9, Math.min(1.14, 0.92 + ((clamped - minW) / (360 - minW)) * 0.22));
    document.documentElement.style.setProperty('--sidebar-width', `${clamped}px`);
    document.documentElement.style.setProperty('--nav-scale', scale.toFixed(3));
    if ($('nav-size-label')) $('nav-size-label').textContent = `${clamped}px`;
    if (persist) {
      try { localStorage.setItem('netgit.sidebarWidth', String(clamped)); } catch (_e) {}
    }
    return clamped;
  }

  function bindListeners() {
    let sidebarWidthPx = 252;
    try {
      const storedW = Number(localStorage.getItem('netgit.sidebarWidth') || 0);
      if (storedW >= 188 && storedW <= 360) sidebarWidthPx = storedW;
    } catch (_e) {}
    sidebarWidthPx = applySidebarWidth(sidebarWidthPx, false);

    $('sidebar-toggle').addEventListener('click', () => {
      const sb = $('sidebar');
      if (window.innerWidth <= 920) sb.classList.toggle('mobile-open');
      else sb.classList.toggle('collapsed');
    });

    if ($('nav-size-dec')) {
      $('nav-size-dec').addEventListener('click', () => {
        $('sidebar').classList.remove('collapsed');
        sidebarWidthPx = applySidebarWidth(sidebarWidthPx - 24);
      });
    }
    if ($('nav-size-inc')) {
      $('nav-size-inc').addEventListener('click', () => {
        $('sidebar').classList.remove('collapsed');
        sidebarWidthPx = applySidebarWidth(sidebarWidthPx + 24);
      });
    }

    const resizer = $('sidebar-resizer');
    if (resizer) {
      let dragging = false;
      resizer.addEventListener('mousedown', (e) => {
        e.preventDefault();
        dragging = true;
        $('sidebar').classList.remove('collapsed');
        $('sidebar').classList.add('resizing');
        resizer.classList.add('active');
      });
      window.addEventListener('mousemove', (e) => {
        if (!dragging) return;
        sidebarWidthPx = applySidebarWidth(e.clientX);
      });
      window.addEventListener('mouseup', () => {
        if (!dragging) return;
        dragging = false;
        $('sidebar').classList.remove('resizing');
        resizer.classList.remove('active');
      });
      resizer.addEventListener('dblclick', () => {
        $('sidebar').classList.remove('collapsed');
        sidebarWidthPx = applySidebarWidth(252);
      });
    }

    window.addEventListener('resize', () => {
      sidebarWidthPx = applySidebarWidth(sidebarWidthPx, false);
    });

    $('wide-toggle-btn').addEventListener('click', () => {
      const wide = $('workspace-inner').classList.toggle('wide-mode');
      $('wide-toggle-label').textContent = wide ? 'Balanced' : 'Expand Layout';
      if (wide) {
        if (!$('sidebar').classList.contains('collapsed')) {
          sidebarWidthPx = applySidebarWidth(212);
        }
      } else {
        sidebarWidthPx = applySidebarWidth(252);
      }
    });

    document.querySelectorAll('[data-goto]').forEach((btn) => {
      btn.addEventListener('click', () => navigateTo(btn.dataset.goto));
    });

    document.querySelectorAll('.lang-btn').forEach((btn) => {
      btn.addEventListener('click', () => applyLanguage(btn.dataset.lang, true));
    });
    if ($('dash-ticket-btn')) $('dash-ticket-btn').addEventListener('click', prepareItTicket);
    if ($('scan-ticket-btn')) $('scan-ticket-btn').addEventListener('click', prepareItTicket);
    if ($('dash-run-selected-btn')) {
      $('dash-run-selected-btn').addEventListener('click', () => {
        navigateTo('scan');
        startFullScan();
      });
    }

    $('topbar-scan-btn').addEventListener('click', () => openScanConfigModal());

    if ($('dash-run-scan-btn')) {
      $('dash-run-scan-btn').addEventListener('click', () => {
        navigateTo('scan');
        startFullScan();
      });
    }

    $('topbar-refresh-btn').addEventListener('click', () => openRefreshConfirmModal());

    if ($('refresh-confirm-cancel')) {
      $('refresh-confirm-cancel').addEventListener('click', closeRefreshConfirmModal);
    }
    if ($('refresh-confirm-modal')) {
      $('refresh-confirm-modal').addEventListener('click', (e) => {
        if (e.target === $('refresh-confirm-modal')) closeRefreshConfirmModal();
      });
    }
    if ($('refresh-confirm-yes')) {
      $('refresh-confirm-yes').addEventListener('click', async () => {
        closeRefreshConfirmModal();
        $('ctx-host').textContent = 'Detecting…';
        $('ctx-os').textContent = 'Detecting…';
        $('ctx-adapter').textContent = 'Detecting…';
        $('ctx-ip').textContent = '–';
        $('dash-ip').textContent = '–';
        $('dash-endpoint-sub').textContent = 'Re-detecting host, IP, and adapter from the start…';
        if ($('ai-ctx-bar')) $('ai-ctx-bar').textContent = 'Resetting host context and re-running discovery from the start…';
        const a = api();
        if (a) await a.refresh_from_start();
        showToast('Re-running host, IP, and adapter discovery from the start…');
      });
    }

    // Scan Config Modal Controls
    if ($('scan-config-modal')) {
      $('scan-config-modal').addEventListener('click', (e) => {
        if (e.target === $('scan-config-modal')) closeScanConfigModal();
      });
    }
    if ($('scan-modal-cancel-btn')) $('scan-modal-cancel-btn').addEventListener('click', closeScanConfigModal);
    if ($('scan-modal-advanced-btn')) {
      $('scan-modal-advanced-btn').addEventListener('click', () => {
        closeScanConfigModal();
        navigateTo('scan');
        if ($('targets-panel')) {
          $('targets-panel').style.display = 'grid';
          if ($('targets-arrow')) $('targets-arrow').textContent = '▾';
        }
      });
    }
    if ($('scan-modal-start-btn')) {
      $('scan-modal-start-btn').addEventListener('click', () => {
        closeScanConfigModal();
        navigateTo('scan');
        startFullScan();
      });
    }
    if ($('scan-modal-auth-cb')) {
      $('scan-modal-auth-cb').addEventListener('change', (e) => {
        if ($('scan-auth-cb')) $('scan-auth-cb').checked = e.target.checked;
      });
    }
    if ($('scan-auth-cb')) {
      $('scan-auth-cb').addEventListener('change', (e) => {
        if ($('scan-modal-auth-cb')) $('scan-modal-auth-cb').checked = e.target.checked;
      });
    }
    const syncTopoOpt = (val) => {
      state.scanAutoTopo = Boolean(val);
      if ($('scan-opt-auto-topo')) $('scan-opt-auto-topo').checked = state.scanAutoTopo;
      if ($('scan-modal-topo-cb')) $('scan-modal-topo-cb').checked = state.scanAutoTopo;
    };
    const syncRemOpt = (val) => {
      state.scanIncludeRemediation = Boolean(val);
      if ($('scan-opt-remediation')) $('scan-opt-remediation').checked = state.scanIncludeRemediation;
      if ($('scan-modal-remediation-cb')) $('scan-modal-remediation-cb').checked = state.scanIncludeRemediation;
      if ($('export-remediation-cb')) $('export-remediation-cb').checked = state.scanIncludeRemediation;
      if (state.currentView === 'export') refreshExportPreview();
    };
    if ($('scan-opt-auto-topo')) $('scan-opt-auto-topo').addEventListener('change', (e) => syncTopoOpt(e.target.checked));
    if ($('scan-modal-topo-cb')) $('scan-modal-topo-cb').addEventListener('change', (e) => syncTopoOpt(e.target.checked));
    if ($('scan-opt-remediation')) $('scan-opt-remediation').addEventListener('change', (e) => syncRemOpt(e.target.checked));
    if ($('scan-modal-remediation-cb')) $('scan-modal-remediation-cb').addEventListener('change', (e) => syncRemOpt(e.target.checked));
    if ($('export-remediation-cb')) $('export-remediation-cb').addEventListener('change', (e) => syncRemOpt(e.target.checked));

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeRefreshConfirmModal();
        closeScanConfigModal();
      }
    });

    $('global-search').addEventListener('input', (e) => {
      state.searchQuery = e.target.value || '';
      if (state.currentView !== 'scan') navigateTo('scan');
      renderModulesGrid();
      renderFindings();
    });

    // Footer
    $('footer-update-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      $('footer-update-state').textContent = 'Checking…';
      await a.check_updates(true);
    });

    $('footer-verify-btn').addEventListener('click', () => navigateTo('export'));

    $('startup-update-cb').addEventListener('change', async (e) => {
      const a = api();
      if (!a) return;
      const res = await a.set_update_check(e.target.checked);
      if (!res.ok) e.target.checked = res.enabled;
    });

    $('update-open-btn').addEventListener('click', () => {
      const url = $('update-banner').dataset.url;
      if (url && api()) api().open_external(url);
    });
    $('update-verify-btn').addEventListener('click', () => navigateTo('export'));
    $('update-dismiss-btn').addEventListener('click', () => $('update-banner').classList.remove('show'));

    // Scan controls
    $('toggle-grid-btn').addEventListener('click', (e) => {
      const grid = $('modules-grid');
      const hidden = grid.style.display === 'none';
      grid.style.display = hidden ? 'grid' : 'none';
      e.target.textContent = hidden ? 'Hide modules ▲' : 'Show modules ▼';
    });

    $('targets-toggle-btn').addEventListener('click', () => {
      const p = $('targets-panel');
      const open = p.style.display === 'none';
      p.style.display = open ? 'grid' : 'none';
      $('targets-arrow').textContent = open ? '▾' : '▸';
    });

    $('run-scan-btn').addEventListener('click', () => startFullScan());
    $('cancel-scan-btn').addEventListener('click', async () => {
      if (api()) await api().cancel_scan();
      $('cancel-scan-btn').disabled = true;
      showToast('Cancelling scan…');
    });

    if ($('scan-collapse-groups-btn')) {
      $('scan-collapse-groups-btn').addEventListener('click', () => {
        const layers = new Set();
        document.querySelectorAll('.layer-toggle-btn').forEach((b) => layers.add(b.dataset.layer));
        const allCollapsed = layers.size > 0 && Array.from(layers).every((l) => state.collapsedGroups.has(l));
        if (allCollapsed) state.collapsedGroups.clear();
        else layers.forEach((l) => state.collapsedGroups.add(l));
        renderFindings();
      });
    }

    if ($('scan-export-anon-cb')) {
      $('scan-export-anon-cb').addEventListener('change', (e) => {
        $('export-anon-cb').checked = e.target.checked;
        refreshExportPreview();
      });
    }

    document.querySelectorAll('.scan-qexport-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const a = api();
        if (!a) return;
        const anon = $('scan-export-anon-cb') ? $('scan-export-anon-cb').checked : $('export-anon-cb').checked;
        const inclRem = $('scan-opt-remediation') ? $('scan-opt-remediation').checked : state.scanIncludeRemediation;
        const res = await a.save_export(btn.dataset.quickExport, anon, null, inclRem);
        if (res.ok) showToast(`Exported ${res.format.toUpperCase()}: ${res.path}`);
        else if (!res.cancelled) showToast(res.error || 'Export failed.');
      });
    });

    document.querySelectorAll('.scan-filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.scanFilter = btn.dataset.filter;
        document.querySelectorAll('.scan-filter-btn').forEach((b) => {
          b.className = `scan-filter-btn ${b.dataset.filter === state.scanFilter ? 'btn-violet' : 'btn-skeuo'}`;
        });
        renderFindings();
      });
    });

    // Topology
    if ($('topo-view-diagram') && $('topo-view-cards')) {
      $('topo-view-diagram').addEventListener('click', () => {
        $('topo-diagram-wrap').style.display = 'block';
        $('topo-flow').style.display = 'none';
        $('topo-view-diagram').className = 'btn-violet';
        $('topo-view-cards').className = 'btn-skeuo';
      });
      $('topo-view-cards').addEventListener('click', () => {
        $('topo-diagram-wrap').style.display = 'none';
        $('topo-flow').style.display = 'grid';
        $('topo-view-cards').className = 'btn-violet';
        $('topo-view-diagram').className = 'btn-skeuo';
      });
    }
    $('topo-anon-cb').addEventListener('change', () => refreshTopology(false));
    $('topo-refresh-btn').addEventListener('click', () => refreshTopology(true));
    if ($('topo-run-scan-btn')) {
      $('topo-run-scan-btn').addEventListener('click', () => {
        const topoPreset = state.app && (state.app.presets || []).find((p) => p.key === 'topology');
        startFullScan(topoPreset ? topoPreset.modules : null);
        showToast('Running Topology & Path diagnostic checks…');
      });
    }
    if ($('ep-open-win-btn')) {
      $('ep-open-win-btn').addEventListener('click', async () => {
        const a = api();
        if (!a) return;
        const res = await a.open_endpoint_window();
        if (!res.ok) showToast(res.error || 'Could not open Endpoint Security window.');
      });
    }
    if ($('ep-main-start-btn')) {
      $('ep-main-start-btn').addEventListener('click', async () => {
        const a = api();
        if (!a) return;
        const label = $('ep-main-label-inp') ? $('ep-main-label-inp').value : '';
        const res = await a.ep_start({ label });
        if (!res.ok) showToast(res.error || 'Could not start Endpoint Security audit.');
      });
    }
    if ($('ep-main-relaunch-btn')) {
      $('ep-main-relaunch-btn').addEventListener('click', () => triggerAdminRelaunch('endpoint'));
    }
    if ($('nmap-relaunch-btn')) {
      $('nmap-relaunch-btn').addEventListener('click', () => triggerAdminRelaunch('nmap'));
    }
    if ($('ws-relaunch-btn')) {
      $('ws-relaunch-btn').addEventListener('click', () => triggerAdminRelaunch('wireshark'));
    }
    if ($('ep-main-cancel-btn')) {
      $('ep-main-cancel-btn').addEventListener('click', () => api() && api().ep_cancel());
    }
    if ($('ep-main-search')) {
      $('ep-main-search').addEventListener('input', (e) => {
        state.epSearch = e.target.value || '';
        renderEndpointFindingsMain();
      });
    }
    document.querySelectorAll('.ep-main-filter-btn').forEach((b) => {
      b.addEventListener('click', () => {
        state.epSevFilter = b.dataset.epsev || 'ALL';
        document.querySelectorAll('.ep-main-filter-btn').forEach((x) => {
          x.className = `ep-main-filter-btn ${x.dataset.epsev === state.epSevFilter ? 'btn-violet' : 'btn-skeuo'}`;
        });
        renderEndpointFindingsMain();
      });
    });
    if ($('ep-main-open-html-btn')) $('ep-main-open-html-btn').addEventListener('click', () => api() && api().ep_open_report('html'));
    if ($('ep-main-open-pdf-btn')) $('ep-main-open-pdf-btn').addEventListener('click', () => api() && api().ep_open_report('pdf'));
    if ($('ep-main-open-xml-btn')) $('ep-main-open-xml-btn').addEventListener('click', () => api() && api().ep_open_report('xml'));
    if ($('ep-main-open-dir-btn')) $('ep-main-open-dir-btn').addEventListener('click', () => api() && api().ep_open_report('folder'));
    if ($('ep-main-view-xml-btn')) {
      $('ep-main-view-xml-btn').addEventListener('click', async () => {
        const a = api();
        if (!a) return;
        const res = await a.ep_get_xml();
        if (!res.ok) { showToast(res.error || 'No XML report available yet.'); return; }
        if ($('ep-main-xml-path')) $('ep-main-xml-path').textContent = res.path || res.name || 'EndpointReport.xml';
        if ($('ep-main-xml-pre')) $('ep-main-xml-pre').textContent = res.xml || '';
        if ($('ep-main-xml-panel')) {
          $('ep-main-xml-panel').style.display = 'block';
          $('ep-main-xml-panel').open = true;
        }
      });
    }
    if ($('ep-main-open-xml-file-btn')) {
      $('ep-main-open-xml-file-btn').addEventListener('click', async () => {
        const a = api();
        if (!a) return;
        const res = await a.open_xml_file('');
        if (!res.ok) {
          if (!res.cancelled) showToast(res.error || 'Could not open XML file.');
          return;
        }
        const sum = res.summary || {};
        const cnt = sum.counts || {};
        applyEpOutcomeMain({
          ok: true,
          duration_s: 0,
          good: cnt.good || 0,
          bad: cnt.bad || (sum.findings || []).length,
          not_checked: cnt.not_checked || (sum.not_checked_items || []).length,
          checks_done: cnt.checks_done || cnt.checks_total || (sum.findings || []).length,
          checks_total: cnt.checks_total || (sum.findings || []).length,
          severity_counts: sum.severity_counts || {},
          device: sum.device || {},
          findings: sum.findings || [],
          not_checked_items: sum.not_checked_items || [],
        });
        if ($('ep-main-status')) $('ep-main-status').textContent = `Loaded XML: ${res.name} (<${sum.root_tag || 'xml'}>, ${sum.node_count || 0} nodes)`;
        if ($('ep-main-xml-path')) $('ep-main-xml-path').textContent = res.path || res.name || 'Loaded XML';
        if ($('ep-main-xml-pre')) $('ep-main-xml-pre').textContent = res.xml || '';
        if ($('ep-main-xml-panel')) {
          $('ep-main-xml-panel').style.display = 'block';
          $('ep-main-xml-panel').open = true;
        }
        showToast(`Opened XML file: ${res.name}`);
      });
    }
    if ($('ep-main-xml-copy-btn')) {
      $('ep-main-xml-copy-btn').addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        const txt = $('ep-main-xml-pre') ? $('ep-main-xml-pre').textContent : '';
        if (txt) copyText(txt, 'XML copied to clipboard.');
      });
    }
    $('topo-copy-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const anon = $('topo-anon-cb').checked;
      const res = await a.get_topology(anon, false);
      if (res.ok && res.topology) {
        await copyText(res.topology.text, anon ? 'Anonymized topology summary copied.' : 'Topology summary copied.');
      }
    });

    // Watch
    $('watch-toggle-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      if (state.watchRunning) {
        await a.stop_watch();
      } else {
        const res = await a.start_watch({
          targets: $('watch-targets-input').value,
          interval: Number($('watch-interval-select').value || 2),
        });
        if (res.ok) {
          state.watchRunning = true;
          state.watchTransitions = [];
          $('watch-toggle-btn').textContent = 'Stop Watch';
          $('watch-targets-input').disabled = true;
          $('watch-interval-select').disabled = true;
          if (res.targets) $('watch-targets-input').value = res.targets.join(', ');
        } else {
          showToast(res.error || 'Invalid watch target.');
        }
      }
    });
    $('watch-clear-btn').addEventListener('click', () => {
      state.watchEvents = [];
      state.watchTransitions = [];
      renderWatchLog();
    });
    if ($('watch-copy-log-btn')) {
      $('watch-copy-log-btn').addEventListener('click', () => {
        const lines = [...(state.watchTransitions || []), ...state.watchEvents.map((e) => `[${e.ts}] ${e.text}`)];
        copyText(lines.join('\n') || 'No watch events recorded.', 'Watch log copied.');
      });
    }
    document.querySelectorAll('.watch-filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.watchFilter = btn.dataset.wfilter;
        document.querySelectorAll('.watch-filter-btn').forEach((b) => {
          b.className = `watch-filter-btn ${b.dataset.wfilter === state.watchFilter ? 'btn-violet' : 'btn-skeuo'}`;
        });
        renderWatchLog();
      });
    });

    // Compare
    if ($('cmp-run-btn')) {
      $('cmp-run-btn').addEventListener('click', async () => api() && renderCompareResult(await api().compare_compute()));
    }
    $('cmp-left-curr').addEventListener('click', async () => api() && renderCompareResult(await api().compare_use_current('left')));
    $('cmp-right-curr').addEventListener('click', async () => api() && renderCompareResult(await api().compare_use_current('right')));
    $('cmp-left-open').addEventListener('click', async () => api() && renderCompareResult(await api().compare_load_file('left', null)));
    $('cmp-right-open').addEventListener('click', async () => api() && renderCompareResult(await api().compare_load_file('right', null)));

    // AI Assistant
    $('ai-tab-chat').addEventListener('click', () => showAiTab('chat'));
    $('ai-tab-settings').addEventListener('click', () => showAiTab('settings'));
    $('ai-mode-offline').addEventListener('click', () => {
      state.aiMode = 'offline';
      $('ai-mode-offline').className = 'btn-violet';
      $('ai-mode-cloud').className = 'btn-skeuo';
      renderNavigation();
    });
    $('ai-mode-cloud').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const chk = await a.ai_check_cloud();
      if (!chk.ok) {
        showToast(chk.error || 'Configure Cloud AI settings first.');
        $('ai-settings-msg').textContent = chk.error || 'Cloud AI needs configuration.';
        $('ai-settings-msg').style.color = 'var(--warn-color)';
        showAiTab('settings');
        return;
      }
      if (!window.confirm('Send masked diagnostic questions (without IPs, hostnames, or credentials) to your configured Cloud AI provider?')) {
        return;
      }
      state.aiMode = 'cloud';
      $('ai-mode-cloud').className = 'btn-violet';
      $('ai-mode-offline').className = 'btn-skeuo';
      renderNavigation();
    });
    $('ai-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const q = $('ai-input').value.trim();
      if (!q) return;
      $('ai-input').value = '';
      askAi(q);
    });
    $('ai-clear-btn').addEventListener('click', async () => {
      $('ai-log').innerHTML = '';
      if (api()) await api().ai_reset();
      appendAiMessage('bot', 'NetGit (offline)', 'Ask about your latest scan, slow connections, DNS, firewall, or troubleshooting commands.');
    });
    $('ai-preview-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const res = await a.ai_preview($('ai-input').value || 'What is wrong?');
      if (res.ok) appendAiMessage('bot', 'Redacted Cloud Payload Preview', res.text);
      else showToast(res.error || 'Preview unavailable.');
    });
    $('ai-provider-sel').addEventListener('change', (e) => {
      const prov = state.app && state.app.ai && state.app.ai.providers[e.target.value];
      if (prov) {
        $('ai-model-inp').value = prov.model || '';
        $('ai-endpoint-inp').value = prov.endpoint || '';
      }
    });
    $('ai-save-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const res = await a.ai_save_settings({
        ai_provider: $('ai-provider-sel').value,
        ai_model: $('ai-model-inp').value,
        ai_endpoint: $('ai-endpoint-inp').value,
        ai_key: $('ai-key-inp').value,
        ai_notice_ack: $('ai-notice-cb').checked,
        ai_restore: $('ai-restore-cb') ? $('ai-restore-cb').checked : true,
        ai_cloud: $('ai-enable-cb').checked,
      });
      $('ai-settings-msg').textContent = res.ok ? res.message : res.error;
      $('ai-settings-msg').style.color = res.ok ? 'var(--pass-color)' : 'var(--fail-color)';
      if (res.ok) hydrateAiSettings(res.ai);
    });
    $('ai-delkey-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const res = await a.ai_clear_key();
      $('ai-settings-msg').textContent = res.ok ? res.message : res.error;
      if (res.ok) hydrateAiSettings(res.ai);
    });

    // Nmap
    $('nmap-profile-sel').addEventListener('change', (e) => {
      const opt = e.target.selectedOptions[0];
      $('nmap-profile-desc').textContent = opt ? (opt.dataset.desc || '') : '';
    });
    $('nmap-subnet-btn').addEventListener('click', async () => {
      if (api()) $('nmap-target-inp').value = await api().nmap_default_subnet();
    });
    $('nmap-redetect-btn').addEventListener('click', initNmap);
    $('nmap-copy-cmd-btn').addEventListener('click', () => copyText($('nmap-install-cmd').textContent, 'Install command copied.'));
    $('nmap-download-btn').addEventListener('click', () => {
      const url = $('nmap-guide').dataset.url;
      if (url && api()) api().open_external(url);
    });
    $('nmap-run-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const payload = {
        target: $('nmap-target-inp').value,
        profile: $('nmap-profile-sel').value,
        authorized: $('nmap-auth-cb').checked,
      };
      let res = await a.nmap_start(payload);
      if (!res.ok && res.needs_confirm) {
        if (!window.confirm(res.warning || 'Proceed with this Nmap scan?')) return;
        res = await a.nmap_start({ ...payload, confirmed: true });
      }
      if (!res.ok) return showToast(res.error || 'Could not start Nmap.');
      $('nmap-run-btn').disabled = true;
      $('nmap-stop-btn').disabled = false;
      $('nmap-bar').style.width = '5%';
      $('nmap-status').textContent = `Running ${res.profile}…`;
    });
    $('nmap-stop-btn').addEventListener('click', async () => api() && api().nmap_stop());
    if ($('nmap-copy-csv-btn')) {
      $('nmap-copy-csv-btn').addEventListener('click', async () => {
        if (!api()) return;
        const res = await api().nmap_copy_csv($('nmap-anon-cb').checked);
        if (res.ok) copyText(res.csv, 'Nmap CSV copied.');
        else showToast(res.error || 'Run an Nmap scan first.');
      });
    }
    $('nmap-csv-btn').addEventListener('click', async () => {
      if (!api()) return;
      const res = await api().nmap_export_csv($('nmap-anon-cb').checked, null);
      if (res.ok) showToast(`Saved CSV: ${res.path}`);
      else if (!res.cancelled) showToast(res.error || 'Export failed.');
    });

    // Wireshark
    $('ws-filter-sel').addEventListener('change', (e) => {
      const opt = e.target.selectedOptions[0];
      $('ws-filter-hint').textContent = opt ? (opt.dataset.hint || '') : '';
    });
    $('ws-redetect-btn').addEventListener('click', initWireshark);
    $('ws-refresh-ifaces').addEventListener('click', refreshWsInterfaces);
    $('ws-copy-cmd-btn').addEventListener('click', () => copyText($('ws-install-cmd').textContent, 'Install command copied.'));
    $('ws-download-btn').addEventListener('click', () => {
      const url = $('ws-guide').dataset.url;
      if (url && api()) api().open_external(url);
    });
    $('ws-start-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const res = await a.ws_start({
        device: $('ws-iface-sel').value,
        filter_key: $('ws-filter-sel').value,
        duration: Number($('ws-duration-sel').value || 10),
        authorized: $('ws-auth-cb').checked,
      });
      if (!res.ok) return showToast(res.error || 'Cannot start capture.');
      $('ws-start-btn').disabled = true;
      $('ws-stop-btn').disabled = false;
      $('ws-bar').style.width = '2%';
      $('ws-status').textContent = `Capturing for ${res.duration} s…`;
    });
    $('ws-stop-btn').addEventListener('click', async () => api() && api().ws_stop());
    $('ws-save-btn').addEventListener('click', async () => {
      if (!api()) return;
      const res = await api().ws_save_pcap(null);
      if (res.ok) showToast(`Saved capture: ${res.path}`);
      else if (!res.cancelled) showToast(res.error || 'Save failed.');
    });
    $('ws-open-btn').addEventListener('click', async () => api() && api().ws_open_wireshark());
    $('ws-del-btn').addEventListener('click', async () => {
      if (!api()) return;
      await api().ws_delete_pcap();
      $('ws-open-btn').disabled = true;
      $('ws-save-btn').disabled = true;
      $('ws-del-btn').disabled = true;
      $('ws-insights').innerHTML = '';
      $('ws-status').textContent = 'Capture deleted.';
    });

    // API Connectors tabs & actions
    document.querySelectorAll('.conn-tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const tab = btn.dataset.ctab;
        document.querySelectorAll('.conn-panel').forEach((p) => { p.style.display = p.id === `conn-panel-${tab}` ? 'flex' : 'none'; });
        document.querySelectorAll('.conn-tab-btn').forEach((b) => { b.className = `conn-tab-btn ${b.dataset.ctab === tab ? 'btn-violet' : 'btn-skeuo'}`; });
      });
    });

    $('conn-threats-save').addEventListener('click', async () => {
      if (!api()) return;
      const res = await api().connector_save('threats', {
        abuseipdb_key: $('conn-abuse-inp').value,
        virustotal_key: $('conn-vt-inp').value,
      });
      $('conn-threats-status').textContent = res.ok ? res.message : res.error;
      if (res.ok) { $('conn-abuse-inp').value = ''; $('conn-vt-inp').value = ''; hydrateConnectors(res.connectors); }
    });
    $('conn-threats-clear').addEventListener('click', async () => {
      if (!api()) return;
      const res = await api().connector_clear('threats');
      $('conn-threats-status').textContent = res.ok ? res.message : res.error;
      if (res.ok) hydrateConnectors(res.connectors);
    });
    $('conn-threats-check').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const prev = await a.connector_preview_peers();
      if (!prev.ok) { $('conn-threats-status').textContent = prev.error; return; }
      if (prev.count === 0) {
        $('conn-threats-status').textContent = 'No active external public IPs found on this PC right now.';
        return;
      }
      const msg = `Send ${prev.count} active public IP address(es) from this PC to ${(prev.services || []).join(' and ')} for reputation lookup?`;
      if (!window.confirm(msg)) return;
      const res = await a.connector_check_peers();
      if (!res.ok) { $('conn-threats-status').textContent = res.error; return; }
      $('conn-threats-check').disabled = true;
      $('conn-threats-cancel').disabled = false;
      $('conn-threats-status').textContent = 'Checking active connections…';
    });
    $('conn-threats-cancel').addEventListener('click', async () => api() && api().connector_cancel_peers());
    if ($('conn-copy-sql-btn')) {
      $('conn-copy-sql-btn').addEventListener('click', () => copyText($('conn-supa-sql').textContent, 'Supabase setup SQL copied.'));
    }

    $('conn-alert-save').addEventListener('click', async () => {
      if (!api()) return;
      const res = await api().connector_save('alerts', {
        webhook_url: $('conn-wh-inp').value,
        alert_auto: $('conn-alert-auto').checked,
        alert_anonymize: $('conn-alert-anon').checked,
      });
      $('conn-alerts-status').textContent = res.ok ? res.message : res.error;
      if (res.ok) { $('conn-wh-inp').value = ''; hydrateConnectors(res.connectors); }
    });
    $('conn-alert-clear').addEventListener('click', async () => {
      if (!api()) return;
      const res = await api().connector_clear('alerts');
      if (res.ok) hydrateConnectors(res.connectors);
    });
    $('conn-alert-auto').addEventListener('change', (e) => api() && api().connector_set_flag('alert_auto', e.target.checked));
    $('conn-alert-anon').addEventListener('change', (e) => api() && api().connector_set_flag('alert_anonymize', e.target.checked));
    $('conn-alert-test').addEventListener('click', async () => api() && api().connector_send_alert('test'));
    $('conn-alert-send').addEventListener('click', async () => {
      const res = api() && await api().connector_send_alert('report');
      if (res && !res.ok) $('conn-alerts-status').textContent = res.error;
    });

    $('conn-sync-save').addEventListener('click', async () => {
      if (!api()) return;
      const res = await api().connector_save('sync', {
        supabase_url: $('conn-supa-url').value,
        supabase_key: $('conn-supa-key').value,
        sync_auto: $('conn-sync-auto').checked,
        sync_anonymize: $('conn-sync-anon').checked,
      });
      $('conn-sync-status').textContent = res.ok ? res.message : res.error;
      if (res.ok) { $('conn-supa-key').value = ''; hydrateConnectors(res.connectors); }
    });
    $('conn-sync-clear').addEventListener('click', async () => {
      if (!api()) return;
      const res = await api().connector_clear('sync');
      if (res.ok) hydrateConnectors(res.connectors);
    });
    $('conn-sync-auto').addEventListener('change', (e) => api() && api().connector_set_flag('sync_auto', e.target.checked));
    $('conn-sync-anon').addEventListener('change', (e) => api() && api().connector_set_flag('sync_anonymize', e.target.checked));
    $('conn-sync-test').addEventListener('click', async () => {
      const res = api() && await api().connector_sync_now('test');
      if (res && !res.ok) $('conn-sync-status').textContent = res.error;
    });
    $('conn-sync-send').addEventListener('click', async () => {
      const res = api() && await api().connector_sync_now('report');
      if (res && !res.ok) $('conn-sync-status').textContent = res.error;
    });

    // Export & Verifier
    $('export-anon-cb').addEventListener('change', () => {
      if ($('scan-export-anon-cb')) $('scan-export-anon-cb').checked = $('export-anon-cb').checked;
      refreshExportPreview();
    });
    document.querySelectorAll('.export-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const a = api();
        if (!a) return;
        const fmt = btn.dataset.export;
        const inclRem = $('export-remediation-cb') ? $('export-remediation-cb').checked : state.scanIncludeRemediation;
        const res = await a.save_export(fmt, $('export-anon-cb').checked, null, inclRem);
        if (res.ok) {
          $('export-status').textContent = `Saved ${res.format.toUpperCase()} report: ${res.path}`;
          $('export-open-btn').style.display = 'inline-flex';
          showToast(`Exported ${res.format.toUpperCase()} report.`);
        } else if (!res.cancelled) {
          showToast(res.error || 'Export failed.');
        }
      });
    });
    $('export-copy-btn').addEventListener('click', () => copyText($('export-preview').textContent, 'Report text copied.'));
    $('export-open-btn').addEventListener('click', () => api() && api().open_last_export());

    if ($('verify-howto-copy')) {
      $('verify-howto-copy').addEventListener('click', () => copyText($('verify-howto-cmd').textContent, 'SHA-256 verification command copied.'));
    }
    $('verify-choose-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      const res = await a.pick_verify_file();
      if (res.ok && res.path) {
        state.verifyFilePath = res.path;
        $('verify-file-label').textContent = res.name || res.path;
      }
    });
    $('sha-check-btn').addEventListener('click', async () => {
      const a = api();
      if (!a) return;
      $('sha-check-btn').disabled = true;
      $('verify-choose-btn').disabled = true;
      const res = await a.verify_download(state.verifyFilePath, $('sha-exp').value);
      if (!res.ok) {
        $('sha-check-btn').disabled = false;
        $('verify-choose-btn').disabled = false;
        showToast(res.error || 'Choose a file first.');
      }
    });
  }

  async function hydrateFromBackend() {
    const a = api();
    if (!a) return false;
    const init = await a.get_initial_state();
    state.app = init;
    state.reducedMotion = Boolean(init.reduced_motion);
    if (state.reducedMotion) document.body.classList.add('reduced-motion');

    state.selectedModules = new Set(init.default_modules || []);
    $('topbar-version').textContent = `v${init.version}`;
    $('footer-version').textContent = `v${init.version}`;
    $('startup-update-cb').checked = Boolean(init.update_check);
    if ($('verify-howto-cmd') && init.verify_how_to) {
      $('verify-howto-cmd').textContent = init.verify_how_to;
    }
    if ($('ep-main-tally') && init.endpoint_info) {
      $('ep-main-tally').textContent = `0 / ${init.endpoint_info.expected_checks || 65} checks`;
      if (init.endpoint_info.result) applyEpOutcomeMain(init.endpoint_info.result);
    }
    if ($('ep-main-admin-banner')) {
      $('ep-main-admin-banner').style.display = init.is_admin === false ? 'flex' : 'none';
    }

    let initialLang = init.language || 'en';
    try {
      const savedLang = localStorage.getItem('netgit.lang');
      if (savedLang === 'en' || savedLang === 'ml') initialLang = savedLang;
    } catch (_e) {}

    applySnapshot(init.snapshot);
    renderProfilePills();
    renderModulesGrid();
    refreshPlanCounters();
    renderDashboardReport(init.report);
    renderScanTopoSummary(init.report);
    hydrateAiSettings(init.ai);
    hydrateConnectors(init.connectors);
    applyLanguage(initialLang, false);
    appendAiMessage(
      'bot',
      'NetGit (offline)',
      state.lang === 'ml'
        ? 'നമസ്കാരം! നിങ്ങളുടെ നെറ്റ്‌വർക്ക് സ്കാൻ, ടോപോളജി, IT സപ്പോർട്ട് ടിക്കറ്റുകൾ എന്നിവയിൽ ഞാൻ ഓഫ്‌ലൈനിൽ സഹായിക്കാം.'
        : 'Hi! I answer from your latest NetGit scan, live device context, and networking KB. Everything stays on this PC unless you enable Cloud AI.'
    );
    renderNavigation();
    navigateTo(init.initial_view || 'dashboard');
    initBotAnimation();
    return true;
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindListeners();
    let booted = false;
    const tryBoot = async () => {
      if (booted) return;
      if (api()) {
        booted = true;
        await hydrateFromBackend();
      }
    };
    window.addEventListener('pywebviewready', tryBoot);
    tryBoot();
    const readyPoll = setInterval(() => {
      if (booted) {
        clearInterval(readyPoll);
        return;
      }
      tryBoot();
    }, 35);
  });
})();
