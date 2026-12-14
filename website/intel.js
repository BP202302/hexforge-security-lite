/* HexForge Lite 2.0: grade, stack + CVEs, CSP, TLS, DNS/email, OWASP mapping, config generator,
   finding filters, exports (SARIF/Markdown/CSV) and scan history diff. Plain JS, no dependencies. */
(function () {
  const ES = {
    grade: 'Nota de seguridad', overall: 'Puntuación general', categories: 'Por categoría',
    tabStack: 'Tecnologías', tabCsp: 'CSP', tabTls: 'TLS y HTTPS', tabDns: 'DNS y correo', tabOwasp: 'OWASP Top 10', tabFix: 'Config de arreglo',
    noStack: 'No se identificaron tecnologías.', version: 'Versión', category: 'Categoría', issues: 'Problemas', evidence: 'Evidencia',
    unknown: 'desconocida', ok: 'sin CVE conocidos', eol: 'fin de soporte',
    cspNone: 'El sitio no envía Content-Security-Policy. Abajo tienes una política inicial hecha con lo que carga la página.',
    cspScore: 'Calidad de la CSP', directives: 'Directivas', checks: 'Revisión', suggested: 'Política sugerida (empieza en Report-Only)',
    copy: 'Copiar', copied: 'Copiado', cert: 'Certificado', issuer: 'Emisor', expires: 'Vence', daysLeft: 'días restantes',
    protocols: 'Protocolos', cipher: 'Cifrado negociado', hsts: 'HSTS', redirect: 'HTTP → HTTPS', yes: 'sí', no: 'no', untested: 'no probado',
    noTls: 'No hay HTTPS en este objetivo, o no respondió en el puerto 443.', sans: 'Nombres cubiertos',
    dnsUnavailable: 'No se pudieron consultar los DNS desde el servidor del escáner.',
    spoof: 'Riesgo de suplantación de correo', spoofHigh: 'ALTO: cualquiera puede enviar correo como este dominio',
    spoofMed: 'MEDIO: hay protección parcial', spoofLow: 'BAJO: SPF y DMARC bloquean la suplantación',
    owaspNote: 'Hallazgos por categoría OWASP Top 10 (2021). Toca una fila para filtrar.',
    fixNote: 'Cabeceras que faltan, generadas para tu servidor. Pruébalas antes en un entorno de pruebas.',
    search: 'Buscar en hallazgos…', all: 'Todo', exportLbl: 'Exportar', history: 'Comparado con tu escaneo anterior',
    newF: 'nuevos', fixedF: 'corregidos', same: 'sin cambios', firstScan: 'Primer escaneo de este dominio en este navegador. El próximo mostrará qué cambió.',
    showing: 'Mostrando', of: 'de', clearFilter: 'Quitar filtro',
  };
  const EN = {
    grade: 'Security grade', overall: 'Overall score', categories: 'By category',
    tabStack: 'Tech stack', tabCsp: 'CSP', tabTls: 'TLS & HTTPS', tabDns: 'DNS & email', tabOwasp: 'OWASP Top 10', tabFix: 'Fix config',
    noStack: 'No technologies identified.', version: 'Version', category: 'Category', issues: 'Issues', evidence: 'Evidence',
    unknown: 'unknown', ok: 'no known CVEs', eol: 'end of life',
    cspNone: 'No Content-Security-Policy is sent. Below is a starter policy built from what this page loads.',
    cspScore: 'CSP quality', directives: 'Directives', checks: 'Review', suggested: 'Suggested policy (ship as Report-Only first)',
    copy: 'Copy', copied: 'Copied', cert: 'Certificate', issuer: 'Issuer', expires: 'Expires', daysLeft: 'days left',
    protocols: 'Protocols', cipher: 'Negotiated cipher', hsts: 'HSTS', redirect: 'HTTP → HTTPS', yes: 'yes', no: 'no', untested: 'not tested',
    noTls: 'No HTTPS on this target, or port 443 did not answer.', sans: 'Covered names',
    dnsUnavailable: 'DNS could not be queried from the scanner server.',
    spoof: 'Email spoofing risk', spoofHigh: 'HIGH: anyone can send mail as this domain',
    spoofMed: 'MEDIUM: partial protection', spoofLow: 'LOW: SPF and DMARC block spoofing',
    owaspNote: 'Findings by OWASP Top 10 (2021) category. Tap a row to filter.',
    fixNote: 'Missing headers, generated for your server. Try them in staging first.',
    search: 'Search findings…', all: 'All', exportLbl: 'Export', history: 'Compared with your previous scan',
    newF: 'new', fixedF: 'fixed', same: 'unchanged', firstScan: 'First scan of this host in this browser. The next one will show what changed.',
    showing: 'Showing', of: 'of', clearFilter: 'Clear filter',
  };
  const L = () => ((typeof getLang === 'function' ? getLang() : 'en') === 'es' ? ES : EN);
  const esc = (v) => String(v ?? '').replace(/[&<>'"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[c]));
  const $ = (id) => document.getElementById(id);
  const SEV = ['critical', 'high', 'medium', 'low', 'info'];
  let report = null;
  let filter = { sev: '', owasp: '', q: '' };
  let tab = 'stack';

  /* ---------- grade ---------- */
  function gradeClass(g) { return g === 'n/a' ? 'g-na' : 'g-' + String(g || 'F')[0].toLowerCase(); }
  function renderGrade(intel) {
    const el = $('gradeCard');
    if (!el || !intel?.grade) return;
    const g = intel.grade;
    el.innerHTML = `
      <div class="grade-letter ${gradeClass(g.grade)}" aria-label="${esc(L().grade)} ${esc(g.grade)}">${esc(g.grade)}</div>
      <div class="grade-body">
        <span class="eyebrow small">${esc(L().grade)}</span>
        <div class="grade-score"><b>${esc(g.score)}</b>/100 <small>${esc(L().overall)}</small></div>
        <div class="grade-bars">${g.categories.map((c) => `
          <div class="gbar ${gradeClass(c.grade)}">
            <span>${esc(c.label)}</span>
            <i><em style="width:${c.score == null ? 0 : c.score}%"></em></i>
            <b>${esc(c.grade)}</b>
          </div>`).join('')}
        </div>
      </div>`;
  }

  /* ---------- tabs ---------- */
  const TABS = [['stack', 'tabStack'], ['csp', 'tabCsp'], ['tls', 'tabTls'], ['dns', 'tabDns'], ['owasp', 'tabOwasp'], ['fix', 'tabFix']];
  function renderTabs() {
    const bar = $('intelTabs');
    if (!bar) return;
    bar.innerHTML = TABS.map(([id, key]) =>
      `<button type="button" role="tab" aria-selected="${id === tab}" data-tab="${id}" class="${id === tab ? 'on' : ''}">${esc(L()[key])}${badge(id)}</button>`).join('');
    bar.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => { tab = b.dataset.tab; renderTabs(); renderPanel(); }));
  }
  function badge(id) {
    const i = report?.intel || {};
    let n = 0;
    if (id === 'stack') n = (i.stack?.technologies || []).filter((t) => t.vulns?.length).length;
    if (id === 'csp') n = (i.csp?.checks || []).filter((c) => ['high', 'medium'].includes(c.severity)).length + (i.csp?.present ? 0 : 1);
    if (id === 'tls') n = (i.tls?.issues || []).filter((c) => ['high', 'medium'].includes(c.severity)).length;
    if (id === 'dns') n = (i.dns?.issues || []).filter((c) => ['high', 'medium'].includes(c.severity)).length;
    return n ? ` <span class="tab-badge">${n}</span>` : '';
  }
  function renderPanel() {
    const p = $('intelPanel');
    if (!p) return;
    const i = report?.intel || {};
    p.innerHTML = ({ stack: stackPanel, csp: cspPanel, tls: tlsPanel, dns: dnsPanel, owasp: owaspPanel, fix: fixPanel }[tab])(i);
    p.querySelectorAll('[data-copy]').forEach((b) => b.addEventListener('click', async () => {
      const src = p.querySelector(b.dataset.copy);
      try { await navigator.clipboard.writeText(src.textContent); } catch (e) { /* clipboard blocked */ }
      b.textContent = L().copied; setTimeout(() => { b.textContent = L().copy; }, 1300);
    }));
    p.querySelectorAll('[data-fixtab]').forEach((b) => b.addEventListener('click', () => { fixTarget = b.dataset.fixtab; renderPanel(); }));
    p.querySelectorAll('[data-owasp]').forEach((r) => r.addEventListener('click', () => {
      filter.owasp = filter.owasp === r.dataset.owasp ? '' : r.dataset.owasp; renderFindings();
      $('findings')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }));
  }
  const sevTag = (s) => `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;
  const checkList = (items) => items.length ? `<ul class="check-list">${items.map((c) => `
      <li class="ck-${esc(c.severity)}">${sevTag(c.severity)}<div><b>${esc(c.message)}</b><small>→ ${esc(c.fix)}</small></div></li>`).join('')}</ul>` : '';

  function stackPanel(i) {
    const techs = i.stack?.technologies || [];
    if (!techs.length) return `<p class="muted">${esc(L().noStack)}</p>`;
    return `<div class="table-wrap"><table class="intel-table"><thead><tr><th>Tech</th><th>${esc(L().version)}</th><th>${esc(L().category)}</th><th>${esc(L().issues)}</th></tr></thead><tbody>
      ${techs.map((t) => `<tr class="${t.vulns?.length ? 'row-bad' : t.eol?.length ? 'row-warn' : ''}">
        <td><b>${esc(t.name)}</b><small>${esc((t.evidence || [])[0] || '')}</small></td>
        <td><code>${esc(t.version || L().unknown)}</code></td>
        <td>${esc(t.category)}</td>
        <td>${(t.vulns || []).map((v) => `${sevTag(v.severity)} ${v.ids.map((id) => `<a href="https://nvd.nist.gov/vuln/detail/${esc(id)}" target="_blank" rel="noopener noreferrer">${esc(id)}</a>`).join(' ')}<small>${esc(v.summary)}</small>`).join('')}
            ${(t.eol || []).map((n) => `<span class="sev sev-low">${esc(L().eol)}</span><small>${esc(n)}</small>`).join('')}
            ${!(t.vulns || []).length && !(t.eol || []).length ? `<span class="muted">${t.version ? esc(L().ok) : '–'}</span>` : ''}</td></tr>`).join('')}
      </tbody></table></div>`;
  }

  function meter(score, label) {
    const cls = score >= 80 ? 'good' : score >= 50 ? 'warn' : 'bad';
    return `<div class="meter ${cls}"><span>${esc(label)}</span><i><em style="width:${score}%"></em></i><b>${score}/100</b></div>`;
  }
  function cspPanel(i) {
    const c = i.csp || {};
    const sug = c.suggested || {};
    const head = c.present
      ? `${meter(c.score || 0, L().cspScore)}<p class="muted">source: <code>${esc(c.source)}</code> · ${c.enforced ? 'enforced' : 'report-only'}</p>
         <div class="table-wrap"><table class="intel-table"><thead><tr><th>${esc(L().directives)}</th><th></th></tr></thead><tbody>
         ${(c.directives || []).map((d) => `<tr><td><code>${esc(d.name)}</code></td><td>${d.values.map((v) => `<code class="tok ${/unsafe|\*|^https?:$|^data:$/.test(v) ? 'tok-bad' : ''}">${esc(v)}</code>`).join(' ')}</td></tr>`).join('')}
         </tbody></table></div><h4>${esc(L().checks)}</h4>${checkList(c.checks || [])}`
      : `<p class="callout">${esc(L().cspNone)}</p>`;
    return `${head}<h4>${esc(L().suggested)}</h4>
      <div class="code-box"><button class="btn ghost mini" type="button" data-copy="#cspSuggested">${esc(L().copy)}</button>
      <pre id="cspSuggested">${esc((sug.policy || '').split('; ').join(';\n'))}</pre></div>
      ${(sug.notes || []).length ? `<ul class="note-list">${sug.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}`;
  }

  function tlsPanel(i) {
    const t = i.tls || {};
    if (!t.certificate && !t.negotiated) return `<p class="callout">${esc(L().noTls)}</p>${checkList(t.issues || [])}`;
    const c = t.certificate || {};
    const life = c.lifetime_days || 90;
    const pct = c.days_left == null ? 0 : Math.max(0, Math.min(100, (c.days_left / life) * 100));
    const proto = Object.entries(t.protocols || {}).map(([k, v]) => {
      const legacy = k === 'TLSv1.0' || k === 'TLSv1.1';
      const cls = v == null ? 'p-na' : v ? (legacy ? 'p-bad' : 'p-ok') : (legacy ? 'p-ok' : 'p-off');
      return `<div class="proto ${cls}"><b>${esc(k.replace('TLSv', 'TLS '))}</b><span>${v == null ? esc(L().untested) : v ? esc(L().yes) : esc(L().no)}</span></div>`;
    }).join('');
    const h = t.hsts || {};
    return `<div class="tls-grid">
      <div class="mini-card"><h4>${esc(L().cert)}</h4>
        <p><b>${esc(c.subject || '?')}</b> ${t.verified ? '<span class="sev sev-ok">valid</span>' : '<span class="sev sev-high">invalid</span>'}</p>
        <p class="muted">${esc(L().issuer)}: ${esc(c.issuer || '?')}</p>
        <div class="meter ${c.days_left < 14 ? 'bad' : c.days_left < 30 ? 'warn' : 'good'}"><span>${esc(L().expires)} ${esc((c.not_after || '').slice(0, 10))}</span><i><em style="width:${pct}%"></em></i><b>${esc(c.days_left ?? '?')} ${esc(L().daysLeft)}</b></div>
        <p class="muted">${esc(L().sans)} (${esc(c.san_count || 0)}): ${(c.sans || []).slice(0, 8).map((s) => `<code>${esc(s)}</code>`).join(' ')}</p>
      </div>
      <div class="mini-card"><h4>${esc(L().protocols)}</h4><div class="proto-row">${proto}</div>
        <p class="muted">${esc(L().cipher)}: <code>${esc(t.cipher?.name || '?')}</code> ${esc(t.cipher ? t.cipher.bits + '-bit' : '')}</p>
        <p class="muted">${esc(L().redirect)}: ${t.http_redirect?.upgrades ? `<span class="sev sev-ok">301 → https</span>` : `<code>${esc(t.http_redirect?.status || '–')}</code>`}</p>
        <p class="muted">${esc(L().hsts)}: ${h.present ? `max-age=${esc(h.max_age)}${h.include_subdomains ? '; includeSubDomains' : ''}${h.preload ? '; preload' : ''} ${h.preload_ready ? '<span class="sev sev-ok">preload-ready</span>' : ''}` : '<span class="sev sev-medium">missing</span>'}</p>
      </div></div>${checkList(t.issues || [])}`;
  }

  function dnsPanel(i) {
    const d = i.dns || {};
    if (!d.available) return `<p class="callout">${esc(L().dnsUnavailable)}</p>`;
    const spfOk = d.spf?.record && ['-all', '~all'].includes((d.spf.all || '').toLowerCase());
    const dmarcOk = ['quarantine', 'reject'].includes(d.dmarc?.policy);
    const risk = !d.spf?.record && !d.dmarc?.record ? 'high' : spfOk && dmarcOk ? 'low' : (!dmarcOk && !spfOk ? 'high' : 'medium');
    const cell = (label, ok, value) => `<div class="dns-cell ${ok === true ? 'ok' : ok === false ? 'bad' : 'na'}"><span>${esc(label)}</span><b>${ok === true ? '✓' : ok === false ? '✗' : '·'}</b><code>${esc(value || '—')}</code></div>`;
    return `<div class="spoof spoof-${risk}"><span>${esc(L().spoof)}</span><b>${esc(L()['spoof' + risk[0].toUpperCase() + risk.slice(1)] || risk)}</b></div>
      <div class="dns-grid">
        ${cell('SPF', !!spfOk, d.spf?.record)}
        ${cell('DMARC', dmarcOk, d.dmarc?.record)}
        ${cell('DKIM', d.dkim_selectors?.length ? true : null, (d.dkim_selectors || []).join(', '))}
        ${cell('CAA', !!d.records?.CAA?.length, (d.records?.CAA || []).join(' · '))}
        ${cell('DNSSEC', !!d.dnssec, d.dnssec ? 'AD flag set' : '')}
        ${cell('MX', d.records?.MX?.length ? true : null, (d.records?.MX || []).join(' · '))}
      </div>
      <p class="muted">${esc(d.domain)} · A ${esc((d.records?.A || []).join(', ') || '—')} · AAAA ${esc((d.records?.AAAA || []).length)} · NS ${esc((d.records?.NS || []).join(', ') || '—')}${d.spf?.record ? ` · SPF lookups ${esc(d.spf.lookups)}/10` : ''}</p>
      ${checkList(d.issues || [])}`;
  }

  function owaspPanel(i) {
    const rows = i.owasp || [];
    return `<p class="muted">${esc(L().owaspNote)}</p><div class="owasp-list">${rows.map((r) => `
      <button type="button" class="owasp-row ${r.count ? 'hit sev-row-' + esc(r.worst) : ''} ${filter.owasp === r.id ? 'on' : ''}" data-owasp="${esc(r.id)}">
        <b>${esc(r.id)}</b><span>${esc(r.name.replace(/^A\d+:2021 /, ''))}</span>
        <em>${r.cwes.map((c) => esc(c)).join(' ')}</em><strong>${r.count}</strong></button>`).join('')}</div>`;
  }

  /* ---------- config generator ---------- */
  let fixTarget = 'nginx';
  function wantedHeaders() {
    const h = Object.fromEntries(Object.entries(report?.headers || {}).map(([k, v]) => [k.toLowerCase(), v]));
    const i = report?.intel || {};
    const out = [];
    const csp = i.csp?.present && i.csp.score >= 80 ? null : (i.csp?.suggested?.policy || "default-src 'self'").replace("'nonce-{RANDOM}' ", '');
    if (csp) out.push(['Content-Security-Policy-Report-Only', csp]);
    if (!h['strict-transport-security'] || !i.tls?.hsts?.preload_ready) out.push(['Strict-Transport-Security', 'max-age=31536000; includeSubDomains']);
    if (!h['x-content-type-options']) out.push(['X-Content-Type-Options', 'nosniff']);
    if (!h['referrer-policy']) out.push(['Referrer-Policy', 'strict-origin-when-cross-origin']);
    if (!h['permissions-policy']) out.push(['Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()']);
    if (!h['x-frame-options'] && !/frame-ancestors/.test(h['content-security-policy'] || '')) out.push(['X-Frame-Options', 'SAMEORIGIN']);
    if (!h['cross-origin-opener-policy']) out.push(['Cross-Origin-Opener-Policy', 'same-origin']);
    return out;
  }
  const q = (s) => s.replace(/"/g, '\\"');
  const GEN = {
    nginx: (hs, x) => `# inside server { ... }\n${hs.map(([k, v]) => `add_header ${k} "${q(v)}" always;`).join('\n')}${x.server ? '\nserver_tokens off;' : ''}${x.powered ? '\nfastcgi_hide_header X-Powered-By;\nproxy_hide_header X-Powered-By;' : ''}${x.tls ? '\nssl_protocols TLSv1.2 TLSv1.3;' : ''}`,
    apache: (hs, x) => `# .htaccess or <VirtualHost>\n<IfModule mod_headers.c>\n${hs.map(([k, v]) => `  Header always set ${k} "${q(v)}"`).join('\n')}${x.powered ? '\n  Header unset X-Powered-By' : ''}\n</IfModule>${x.server ? '\nServerTokens Prod\nServerSignature Off' : ''}${x.tls ? '\nSSLProtocol -all +TLSv1.2 +TLSv1.3' : ''}`,
    express: (hs, x) => `// npm i helmet\nconst helmet = require('helmet');\n${x.powered ? "app.disable('x-powered-by');\n" : ''}app.use(helmet());\napp.use((req, res, next) => {\n${hs.map(([k, v]) => `  res.setHeader('${k}', ${JSON.stringify(v)});`).join('\n')}\n  next();\n});`,
    headers: (hs) => `# _headers (Netlify, Cloudflare Pages)\n/*\n${hs.map(([k, v]) => `  ${k}: ${v}`).join('\n')}`,
    vercel: (hs) => JSON.stringify({ headers: [{ source: '/(.*)', headers: hs.map(([key, value]) => ({ key, value })) }] }, null, 2),
  };
  function fixPanel() {
    const hs = wantedHeaders();
    const lowH = Object.keys(report?.headers || {}).map((k) => k.toLowerCase());
    const x = { server: lowH.includes('server'), powered: lowH.includes('x-powered-by'), tls: !!(report?.intel?.tls?.protocols?.['TLSv1.0'] || report?.intel?.tls?.protocols?.['TLSv1.1']) };
    const names = { nginx: 'nginx', apache: 'Apache', express: 'Express', headers: '_headers', vercel: 'vercel.json' };
    return `<p class="muted">${esc(L().fixNote)}</p>
      <div class="seg">${Object.keys(GEN).map((k) => `<button type="button" data-fixtab="${k}" class="${k === fixTarget ? 'on' : ''}">${names[k]}</button>`).join('')}</div>
      <div class="code-box"><button class="btn ghost mini" type="button" data-copy="#fixCode">${esc(L().copy)}</button><pre id="fixCode">${esc(GEN[fixTarget](hs, x))}</pre></div>`;
  }

  /* ---------- findings: filters ---------- */
  function renderFilters() {
    const el = $('findingFilters');
    if (!el) return;
    const counts = Object.fromEntries(SEV.map((s) => [s, (report.findings || []).filter((f) => f.severity === s).length]));
    el.innerHTML = `<input id="fSearch" type="search" placeholder="${esc(L().search)}" value="${esc(filter.q)}" aria-label="${esc(L().search)}">
      <div class="seg">${['', ...SEV].map((s) => `<button type="button" data-sev="${s}" class="${filter.sev === s ? 'on' : ''} ${s ? 'sv-' + s : ''}" ${s && !counts[s] ? 'disabled' : ''}>${s ? esc(s) + ' ' + counts[s] : esc(L().all)}</button>`).join('')}</div>
      <span id="fCount" class="muted"></span>`;
    el.querySelector('#fSearch').addEventListener('input', (e) => { filter.q = e.target.value; renderFindings(false); });
    el.querySelectorAll('[data-sev]').forEach((b) => b.addEventListener('click', () => { filter.sev = b.dataset.sev; renderFilters(); renderFindings(false); }));
  }
  function renderFindings(redrawFilters = true) {
    if (redrawFilters) renderFilters();
    const all = report.findings || [];
    const qx = filter.q.trim().toLowerCase();
    const shown = new Set(all.filter((f) => (!filter.sev || f.severity === filter.sev) && (!filter.owasp || f.owasp_id === filter.owasp) &&
      (!qx || [f.title, f.description, f.evidence, f.id, f.cwe, f.owasp].join(' ').toLowerCase().includes(qx))).map((f) => f.id + '|' + f.title));
    const cards = document.querySelectorAll('#findings .finding');
    cards.forEach((card, idx) => {
      const f = all[idx];
      if (!f) return;
      card.hidden = !shown.has(f.id + '|' + f.title);
      if (!card.querySelector('.std-tags') && (f.owasp || f.cwe)) {
        const tags = document.createElement('div');
        tags.className = 'std-tags';
        tags.innerHTML = `${f.owasp ? `<span class="chip owasp">${esc(f.owasp)}</span>` : ''}${f.cwe ? `<a class="chip cwe" href="https://cwe.mitre.org/data/definitions/${esc(f.cwe.replace('CWE-', ''))}.html" target="_blank" rel="noopener noreferrer" title="${esc(f.cwe_name || '')}">${esc(f.cwe)}</a>` : ''}`;
        card.querySelector('h3')?.before(tags);
      }
    });
    const c = $('fCount');
    if (c) c.innerHTML = `${esc(L().showing)} ${shown.size} ${esc(L().of)} ${all.length}${filter.owasp ? ` · ${esc(filter.owasp)} <button type="button" class="link-btn" id="clrOwasp">${esc(L().clearFilter)}</button>` : ''}`;
    $('clrOwasp')?.addEventListener('click', () => { filter.owasp = ''; renderFindings(); if (tab === 'owasp') renderPanel(); });
  }

  /* ---------- exports ---------- */
  function download(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = Object.assign(document.createElement('a'), { href: url, download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const host = () => { try { return new URL(report.final_url || report.url).hostname; } catch (e) { return 'target'; } };
  function sarif() {
    const level = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
    const score = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };
    const rules = {};
    const results = (report.findings || []).map((f) => {
      rules[f.id] = rules[f.id] || { id: f.id, shortDescription: { text: f.title }, help: { text: f.recommendation },
        properties: { tags: ['security', f.cwe, f.owasp].filter(Boolean), 'security-severity': score[f.severity] || '0.0' } };
      return { ruleId: f.id, level: level[f.severity] || 'note', message: { text: `${f.title}. ${f.description}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: report.final_url || report.url } } }],
        properties: { severity: f.severity, confidence: f.confidence, location: f.location, evidence: f.evidence } };
    });
    return JSON.stringify({ $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
      runs: [{ tool: { driver: { name: 'HexForge Security Lite', version: report.version, informationUri: 'https://github.com/BP202302/hexforge-security-lite', rules: Object.values(rules) } }, results }] }, null, 2);
  }
  function markdown() {
    const i = report.intel || {};
    const g = i.grade || {};
    const lines = [`# HexForge Security Lite report: ${report.final_url || report.url}`, '',
      `**Grade ${g.grade || '?'}** (${g.score ?? '?'}/100) · ${report.count} findings · scanned ${report.generated_at}`, '',
      '| Category | Grade | Score |', '|---|---|---|', ...(g.categories || []).map((c) => `| ${c.label} | ${c.grade} | ${c.score ?? 'n/a'} |`), ''];
    const techs = (i.stack?.technologies || []).filter((t) => t.vulns?.length || t.eol?.length);
    if (techs.length) lines.push('## Vulnerable or end-of-life components', '', ...techs.map((t) => `- **${t.name} ${t.version}**: ${[...t.vulns.map((v) => v.ids.join(', ')), ...t.eol].join('; ')}`), '');
    lines.push('## Findings', '', '| Severity | Finding | OWASP | CWE |', '|---|---|---|---|',
      ...(report.findings || []).map((f) => `| ${f.severity} | ${f.title.replace(/\|/g, '\\|')} | ${f.owasp_id || ''} | ${f.cwe || ''} |`), '');
    (report.findings || []).filter((f) => f.severity !== 'info').forEach((f) => lines.push(`### ${f.title}`, '', f.description, '', `- Where: ${f.location}`, `- Evidence: \`${String(f.evidence).replace(/`/g, "'").slice(0, 300)}\``, `- Fix: ${f.recommendation}`, ''));
    if (i.csp?.suggested?.policy) lines.push('## Suggested CSP', '', '```', i.csp.suggested.policy, '```', '');
    return lines.join('\n');
  }
  function csv() {
    const cols = ['id', 'severity', 'confidence', 'title', 'owasp', 'cwe', 'location', 'evidence', 'recommendation'];
    const cell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    return [cols.join(','), ...(report.findings || []).map((f) => cols.map((c) => cell(f[c])).join(','))].join('\n');
  }
  function renderExports() {
    const el = $('exportBar');
    if (!el) return;
    el.innerHTML = `<span class="muted">${esc(L().exportLbl)}:</span>
      <button class="btn ghost mini" type="button" data-x="sarif">SARIF</button>
      <button class="btn ghost mini" type="button" data-x="md">Markdown</button>
      <button class="btn ghost mini" type="button" data-x="csv">CSV</button>
      <button class="btn ghost mini" type="button" data-x="json">JSON</button>`;
    const stamp = (report.generated_at || '').slice(0, 10);
    el.querySelectorAll('[data-x]').forEach((b) => b.addEventListener('click', () => {
      const base = `hexforge-${host()}-${stamp}`;
      if (b.dataset.x === 'sarif') download(base + '.sarif', sarif(), 'application/json');
      if (b.dataset.x === 'md') download(base + '.md', markdown(), 'text/markdown');
      if (b.dataset.x === 'csv') download(base + '.csv', csv(), 'text/csv');
      if (b.dataset.x === 'json') download(base + '.json', JSON.stringify(report, null, 2), 'application/json');
    }));
  }

  /* ---------- history + diff ---------- */
  const KEY = 'hf_scan_history_v2';
  function loadHistory() { try { return JSON.parse(localStorage.getItem(KEY) || '[]'); } catch (e) { return []; } }
  function renderDiff(isDemo) {
    const el = $('scanDiff');
    if (!el) return;
    const h = host();
    const slim = { at: report.generated_at, host: h, grade: report.intel?.grade?.grade, score: report.intel?.grade?.score,
      ids: (report.findings || []).filter((f) => f.severity !== 'info').map((f) => ({ id: f.id, t: f.title, s: f.severity })) };
    const history = loadHistory();
    const prev = history.filter((r) => r.host === h && r.at !== slim.at).sort((a, b) => (a.at < b.at ? 1 : -1))[0];
    if (!isDemo && !history.some((r) => r.at === slim.at && r.host === h)) {
      history.push(slim);
      try { localStorage.setItem(KEY, JSON.stringify(history.slice(-40))); } catch (e) { /* storage full */ }
    }
    if (!prev) { el.innerHTML = `<p class="muted">${esc(L().firstScan)}</p>`; return; }
    const key = (x) => x.id + '|' + x.t;
    const before = new Map(prev.ids.map((x) => [key(x), x]));
    const now = new Map(slim.ids.map((x) => [key(x), x]));
    const added = [...now.values()].filter((x) => !before.has(key(x)));
    const fixed = [...before.values()].filter((x) => !now.has(key(x)));
    el.innerHTML = `<div class="diff-head"><span class="eyebrow small">${esc(L().history)} · ${esc(new Date(prev.at).toLocaleString())}</span>
        <b>${esc(prev.grade || '?')} → ${esc(slim.grade || '?')}</b> <span class="muted">(${esc(prev.score ?? '?')} → ${esc(slim.score ?? '?')})</span></div>
      <div class="diff-cols"><div class="diff-add"><b>+${added.length} ${esc(L().newF)}</b>${added.map((x) => `<span>${sevTag(x.s)} ${esc(x.t)}</span>`).join('')}</div>
      <div class="diff-fix"><b>−${fixed.length} ${esc(L().fixedF)}</b>${fixed.map((x) => `<span>${sevTag(x.s)} ${esc(x.t)}</span>`).join('')}</div></div>`;
  }

  window.hfIntel = {
    render(data, opts = {}) {
      report = data;
      filter = { sev: '', owasp: '', q: '' };
      renderGrade(data.intel);
      if (data.intel) { renderTabs(); renderPanel(); } else { const s = $('intelSection'); if (s) s.hidden = true; }
      renderFindings();
      renderExports();
      renderDiff(!!opts.demo);
    },
    _gen: { sarif: () => sarif(), markdown: () => markdown(), csv: () => csv() },
  };
})();
