/* ============================================================================
   DGS — سیستم جمع‌آوری داده (رابط کاربری ماژولار)
   ============================================================================ */

(() => {
  'use strict';

  const FA_DIGITS = '۰۱۲۳۴۵۶۷۸۹';
  const PRESETS = {
    pdf: ['pdf'],
    docs: ['pdf', 'epub', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'json'],
    images: ['jpg', 'jpeg', 'png', 'webp', 'gif'],
    music: ['mp3', 'm4a', 'wav', 'flac', 'ogg', 'opus', 'aac'],
    video: ['mp4', 'mkv', 'mov', 'avi', 'webm'],
    archives: ['zip', 'rar', '7z', 'gz'],
    all: ['*'],
    clear: [],
  };

  const DEFAULT_EXTENSIONS = [
    ['PDF', 'pdf'], ['EPUB', 'epub'],
    ['DOC', 'doc'], ['DOCX', 'docx'],
    ['XLS', 'xls'], ['XLSX', 'xlsx'],
    ['PPT', 'ppt'], ['PPTX', 'pptx'],
    ['TXT', 'txt'], ['CSV', 'csv'], ['JSON', 'json'],
    ['ZIP', 'zip'], ['RAR', 'rar'], ['7Z', '7z'], ['GZ', 'gz'],
    ['MP3', 'mp3'], ['M4A', 'm4a'], ['WAV', 'wav'],
    ['FLAC', 'flac'], ['OGG', 'ogg'], ['OPUS', 'opus'], ['AAC', 'aac'],
    ['MP4', 'mp4'], ['MKV', 'mkv'], ['MOV', 'mov'],
    ['AVI', 'avi'], ['WEBM', 'webm'],
    ['JPG', 'jpg'], ['JPEG', 'jpeg'], ['PNG', 'png'],
    ['WEBP', 'webp'], ['GIF', 'gif'],
    ['همه (*)', '*'],
  ];

  const SAMPLE_MESSY_TEXT = `سلام بچه‌ها! لیست منابع پروژه ۱۴۰۰ تا ۱۴۰۵ رو اینجا جمع کردم:
۱) [گزارش سالانه (نسخه نهایی)](https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf)، حتماً ببینید!
۲) لینک تکراری همان فایل: «https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf»
۳) <a href="https://example.com/download?id=42&amp;token=SUPER_SECRET_TOKEN_9876&amp;lang=fa">فایل با امضای موقت</a>
۴) صفحه ویکی‌پدیا با پرانتز متعادل: (https://en.wikipedia.org/wiki/Python_(programming_language))؟
۵) نمونه لینک داخلی برای تست مسدودسازی SSRF: http://127.0.0.1:8080/secret.pdf و http://169.254.169.254/latest/meta-data/
۶) فایل متنی RFC: https://www.rfc-editor.org/rfc/rfc2616.txt؛
۷) لینک تکراری سوم: https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf#page=2
`;

  const state = {
    activeModule: 'overview',
    tgTab: 'dashboard',
    lkTab: 'analyze',
    tgSelectedExts: new Set(['pdf']),
    lkSelectedExts: new Set(['pdf']),
    lkDiscoveredExts: [],
    lkPage: 1,
    lkPageSize: 100,
    lkLastRev: -1,
    lkLastLogLen: -1,
    tgLastLogLen: -1,
    lkPendingToggles: new Map(), // linkId -> boolean (محافظت از انتخاب‌ها هنگام Polling)
    lkCurrentRows: [],
    lkTotalUnique: 0,
    lkDownloading: false,
    lkLastSummary: null,
    lkFilterDirty: false,
    lkMismatchDismissedKey: '',
    tgSendingCode: false,
    pxBusy: false,
    pxState: null,
    storageRoot: '',
    pollInFlight: false,
    searchDebounce: null,
  };

  // ---------- ابزارهای پایه ----------

  const $ = (id) => document.getElementById(id);

  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function asciiDigits(val) {
    return String(val ?? '')
      .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
      .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660));
  }

  function faDigits(val) {
    return String(val ?? '').replace(/[0-9]/g, (d) => FA_DIGITS[Number(d)]);
  }

  function setNotice(elId, message, tone = 'info') {
    const el = $(elId);
    if (!el) return;
    el.className = `notice ${tone}`;
    el.textContent = message;
  }

  async function apiFetch(url, options = {}) {
    const opts = { ...options };
    if (opts.body && !(opts.body instanceof FormData)) {
      opts.headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(url, opts);
    let data = null;
    const ct = resp.headers.get('content-type') || '';
    if (ct.includes('application/json')) {
      data = await resp.json();
    } else {
      data = { detail: await resp.text() };
    }
    if (!resp.ok) {
      const msg = (data && (data.detail || data.message)) || `خطای سرور (HTTP ${faDigits(resp.status)})`;
      throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
    }
    return data;
  }

  // ---------- تم و ساعت/تاریخ دقیق تهران (هجری شمسی) ----------

  function initTheme() {
    const root = document.documentElement;
    const btn = $('theme-toggle');
    const paint = () => {
      const isDark = root.getAttribute('data-theme') !== 'light';
      btn.textContent = isDark ? '☀ روشن' : '◐ تاریک';
      btn.setAttribute('aria-label', isDark ? 'فعال‌کردن تم روشن' : 'فعال‌کردن تم تاریک');
    };
    paint();
    btn.addEventListener('click', () => {
      const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try {
        localStorage.setItem('dgs-theme', next);
        localStorage.setItem('telegram-archiver-theme', next);
      } catch (e) {}
      paint();
    });
  }

  function updateTehranClock() {
    const now = new Date();
    const clockEl = $('fa-clock');
    const dateEl = $('fa-date');
    if (clockEl) {
      try {
        const formatted = new Intl.DateTimeFormat('fa-IR', {
          timeZone: 'Asia/Tehran',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hourCycle: 'h23',
        }).format(now);
        clockEl.textContent = faDigits(formatted);
      } catch (e) {
        clockEl.textContent = '—';
      }
    }
    if (dateEl) {
      try {
        const persianDate = new Intl.DateTimeFormat('fa-IR-u-ca-persian-nu-latn', {
          timeZone: 'Asia/Tehran',
          calendar: 'persian',
          numberingSystem: 'latn',
          weekday: 'long',
          year: 'numeric',
          month: 'long',
          day: 'numeric',
        }).format(now);
        dateEl.textContent = `تقویم شمسی · ${faDigits(persianDate)} · تهران`;
      } catch (e) {
        dateEl.textContent = 'تقویم شمسی · تهران';
      }
    }
  }

  // ---------- ناوبری ماژول‌ها و تب‌ها ----------

  function switchModule(mod) {
    if (!['overview', 'telegram', 'links', 'proxy'].includes(mod)) return;
    state.activeModule = mod;
    try { sessionStorage.setItem('dgs-module', mod); } catch (e) {}

    document.querySelectorAll('.module-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.module === mod);
    });
    document.querySelectorAll('.module-view').forEach((v) => {
      v.classList.toggle('active', v.id === `view-${mod}`);
    });

    if (mod === 'overview') refreshArchives();
    if (mod === 'links' && state.lkLastRev === -1) fetchLinksList();
    pollNow();
  }

  function switchTgTab(tab) {
    state.tgTab = tab;
    try { sessionStorage.setItem('dgs-tg-tab', tab); } catch (e) {}
    document.querySelectorAll('[data-tg-tab]').forEach((b) => {
      const sel = b.dataset.tgTab === tab;
      b.classList.toggle('selected', sel);
      b.setAttribute('aria-selected', sel ? 'true' : 'false');
    });
    document.querySelectorAll('#view-telegram .subtab-panel').forEach((p) => {
      p.classList.toggle('active', p.id === `tg-tab-${tab}`);
    });
  }

  function switchLkTab(tab) {
    state.lkTab = tab;
    try { sessionStorage.setItem('dgs-lk-tab', tab); } catch (e) {}
    document.querySelectorAll('[data-lk-tab]').forEach((b) => {
      const sel = b.dataset.lkTab === tab;
      b.classList.toggle('selected', sel);
      b.setAttribute('aria-selected', sel ? 'true' : 'false');
    });
    document.querySelectorAll('#view-links .subtab-panel').forEach((p) => {
      p.classList.toggle('active', p.id === `lk-tab-${tab}`);
    });
  }

  // ---------- رندر چیپ‌های پسوند ----------

  function renderExtensionChips(containerId, selectedSet, extraDiscovered = []) {
    const container = $(containerId);
    if (!container) return;
    const baseValues = new Set(DEFAULT_EXTENSIONS.map(([, v]) => v));
    const extras = (extraDiscovered || []).filter((ext) => ext && !baseValues.has(ext));

    const items = [
      ...DEFAULT_EXTENSIONS.map(([label, val]) => ({ label, val, discovered: false })),
      ...extras.map((ext) => ({ label: ext.toUpperCase(), val: ext, discovered: true })),
    ];

    container.innerHTML = items
      .map(({ label, val, discovered }) => {
        const checked = selectedSet.has(val);
        const cls = `ext-chip${checked ? ' checked' : ''}${discovered ? ' discovered' : ''}`;
        return `<label class="${cls}"><input type="checkbox" value="${escapeHtml(val)}" ${checked ? 'checked' : ''} /><span>${escapeHtml(label)}</span></label>`;
      })
      .join('');

    container.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
      cb.addEventListener('change', () => {
        const v = cb.value;
        if (cb.checked) {
          if (v === '*') {
            selectedSet.clear();
            selectedSet.add('*');
          } else {
            selectedSet.delete('*');
            selectedSet.add(v);
          }
        } else {
          selectedSet.delete(v);
        }
        syncChipClasses(container, selectedSet);
        if (containerId === 'lk-ext-chips') {
          setLkFilterDirty(true);
          state.lkMismatchDismissedKey = '';
          refreshLkMismatchBanner(false);
        }
      });
    });
  }

  function syncChipClasses(container, selectedSet) {
    container.querySelectorAll('.ext-chip').forEach((lbl) => {
      const inp = lbl.querySelector('input');
      const isChecked = selectedSet.has(inp.value);
      inp.checked = isChecked;
      lbl.classList.toggle('checked', isChecked);
    });
  }

  function setLkFilterDirty(dirty) {
    state.lkFilterDirty = Boolean(dirty && state.lkTotalUnique > 0);
    const hint = $('lk-filter-dirty-hint');
    if (hint) hint.classList.toggle('hidden', !state.lkFilterDirty);
  }

  function getActiveLkAllowedExts() {
    const out = new Set();
    state.lkSelectedExts.forEach((raw) => {
      const t = String(raw || '').trim().toLowerCase();
      if (t === '*') out.add('*');
      else if (t) out.add(t.startsWith('.') ? t : `.${t}`);
    });
    const customEl = $('lk-custom-ext');
    const customRaw = customEl ? customEl.value : '';
    String(customRaw || '')
      .split(/[,;\s،؛]+/)
      .forEach((part) => {
        const t = part.trim().toLowerCase();
        if (!t) return;
        if (t === '*') {
          out.add('*');
          return;
        }
        const cleaned = t.replace(/[^a-z0-9_+.-]/g, '').replace(/^\.+/, '');
        if (cleaned) out.add(`.${cleaned}`);
      });
    return out;
  }

  function formatAllowedExtsLabel(extSet) {
    if (!extSet || extSet.size === 0) return 'بدون پسوند';
    if (extSet.has('*')) return 'همه (*)';
    const arr = Array.from(extSet).sort().map((e) => e.toUpperCase());
    if (arr.length <= 4) return arr.join('، ');
    return `${arr.slice(0, 4).join('، ')} و ${faDigits(arr.length - 4)} مورد دیگر`;
  }

  function computeLkSelectionMismatch(summary) {
    const extCounts = (summary && summary.selected_ext_counts) || {};
    const totalSel = (summary && summary.selected) || 0;
    const allowed = getActiveLkAllowedExts();
    const allowedLabel = formatAllowedExtsLabel(allowed);

    if (totalSel === 0 || allowed.has('*')) {
      return { hasMismatch: false, mismatchCount: 0, matchedCount: totalSel, mismatchText: '', allowedLabel, allowed };
    }

    let mismatchCount = 0;
    let matchedCount = 0;
    const badParts = [];
    Object.entries(extCounts).forEach(([extKey, cnt]) => {
      const n = Number(cnt || 0);
      if (n <= 0) return;
      const norm = extKey === 'بدون پسوند' ? '' : String(extKey).toLowerCase();
      if (norm && allowed.has(norm)) {
        matchedCount += n;
      } else {
        mismatchCount += n;
        const lbl = norm ? norm.toUpperCase() : 'بدون پسوند';
        badParts.push(`${lbl}: ${faDigits(n)}`);
      }
    });

    const mismatchText =
      badParts.length <= 5
        ? badParts.join(' · ')
        : `${badParts.slice(0, 5).join(' · ')} و ${faDigits(badParts.length - 5)} نوع دیگر`;

    return {
      hasMismatch: mismatchCount > 0,
      mismatchCount,
      matchedCount,
      mismatchText,
      allowedLabel,
      allowed,
    };
  }

  function refreshLkMismatchBanner(forceOpen = false) {
    const box = $('lk-dl-mismatch-box');
    if (!box) return;
    if (state.lkDownloading) {
      box.classList.add('hidden');
      return;
    }
    const info = computeLkSelectionMismatch(state.lkLastSummary);
    if (!info.hasMismatch) {
      box.classList.add('hidden');
      return;
    }

    const sig = `${info.allowedLabel}|${info.mismatchCount}|${info.matchedCount}|${info.mismatchText}`;
    if (!forceOpen && state.lkMismatchDismissedKey === sig) {
      box.classList.add('hidden');
      return;
    }

    $('lk-dl-mismatch-title').textContent =
      `هشدار: ${faDigits(info.mismatchCount)} لینک از انتخاب‌های فعلی خارج از فیلتر (${info.allowedLabel}) هستند!`;
    $('lk-dl-mismatch-detail').textContent =
      `موارد خارج از فیلتر: ${info.mismatchText}` +
      (info.matchedCount > 0
        ? ` — مطابق فیلتر: ${faDigits(info.matchedCount)} مورد.`
        : ' — هیچ‌یک از انتخاب‌های فعلی مطابق فیلتر پسوند نیست.');

    const onlyBtn = $('lk-btn-dl-only-filtered');
    if (info.allowed.size === 0) {
      onlyBtn.classList.add('hidden');
    } else {
      onlyBtn.classList.remove('hidden');
      onlyBtn.textContent = `فیلتر و دانلود فقط ${info.allowedLabel}`;
    }

    box.dataset.sig = sig;
    box.classList.remove('hidden');
  }

  async function applyLkFilterNow(presetLabel = '') {
    try {
      const res = await apiFetch('/api/links/filter', {
        method: 'POST',
        body: {
          selected_extensions: Array.from(state.lkSelectedExts),
          custom_extensions: $('lk-custom-ext').value.trim(),
          min_mb: asciiDigits($('lk-min-mb').value),
          max_mb: asciiDigits($('lk-max-mb').value),
          unlimited: $('lk-unlimited').checked,
          include_unknown_size: $('lk-include-unknown').checked,
          direct_only: $('lk-direct-only').checked,
        },
      });
      state.lkPendingToggles.clear();
      state.lkMismatchDismissedKey = '';
      setLkFilterDirty(false);
      let msg = res.message;
      if (presetLabel) {
        msg =
          res.selected_count > 0
            ? `فیلتر «${presetLabel}» اعمال شد: ${faDigits(res.selected_count)} لینک انتخاب شدند.`
            : `فیلتر «${presetLabel}» اعمال شد: ۰ لینک مطابق یافت شد (برای لینک‌های بدون پسوند یا کوتاه، ابتدا «تحلیل لینک‌ها» را بزنید).`;
      }
      setNotice('lk-notice', msg, res.selected_count > 0 ? 'success' : 'warning');
      state.lkLastRev = -1;
      renderLinksState(res.state);
      await fetchLinksList();
      return res;
    } catch (err) {
      setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      return null;
    }
  }

  function initPresets() {
    document.querySelectorAll('.preset-row').forEach((row) => {
      const target = row.dataset.presetTarget;
      row.querySelectorAll('[data-preset]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const presetKey = btn.dataset.preset;
          const vals = PRESETS[presetKey] || [];
          const setRef = target === 'tg' ? state.tgSelectedExts : state.lkSelectedExts;
          const box = $(target === 'tg' ? 'tg-ext-chips' : 'lk-ext-chips');
          setRef.clear();
          vals.forEach((v) => setRef.add(v));
          syncChipClasses(box, setRef);
          if (target === 'lk') {
            if (presetKey === 'clear') {
              $('lk-custom-ext').value = '';
            }
            if (state.lkTotalUnique > 0 && !state.lkDownloading) {
              applyLkFilterNow(btn.textContent.trim());
            } else {
              setLkFilterDirty(true);
              refreshLkMismatchBanner(false);
            }
          }
        });
      });
    });
  }

  // ---------- رندر مراحل (Stages & Steps) ----------

  function updateStageStrip(selector, currentStage) {
    document.querySelectorAll(selector).forEach((pill) => {
      const num = Number(pill.dataset.tgStage || pill.dataset.lkStage);
      pill.classList.toggle('active', num === currentStage);
      pill.classList.toggle('done', num < currentStage);
    });
  }

  function renderSteps(listId, steps) {
    const ul = $(listId);
    if (!ul) return;
    ul.innerHTML = (steps || [])
      .map(
        (s) =>
          `<li><span class="step-name"><span class="step-dot ${escapeHtml(s.state)}"></span>${escapeHtml(s.title)}</span><span class="step-state">${escapeHtml(s.state_label)}</span></li>`
      )
      .join('');
  }

  function statusTone(key) {
    switch (key) {
      case 'direct':
      case 'downloaded':
      case 'resumed':
        return 'success';
      case 'already':
        return 'accent';
      case 'webpage':
      case 'downloading':
        return 'info';
      case 'paused':
      case 'rate_limited':
      case 'skipped_size':
      case 'skipped_html':
      case 'skipped_ext':
        return 'warning';
      case 'blocked_ssrf':
      case 'tls_error':
      case 'auth_required':
      case 'expired':
      case 'timeout':
      case 'error':
        return 'danger';
      default:
        return 'neutral';
    }
  }

  // ---------- رندر نمای کلی (Overview) ----------

  async function refreshArchives() {
    try {
      const data = await apiFetch('/api/archives');
      renderArchivesTable(data.archives || []);
      const rootEl = $('ov-storage-root');
      if (rootEl) rootEl.textContent = data.storage_root || '—';
    } catch (e) {}
  }

  function renderArchivesTable(archives) {
    const body = $('ov-archives-body');
    if (!body) return;
    if (!archives.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty-cell">هنوز پوشه آرشیوی در این مسیر ساخته نشده است.</td></tr>';
      return;
    }
    body.innerHTML = archives
      .map((a) => {
        const badgeCls = a.resume_available ? 'warning' : 'success';
        const kindCls = a.kind === 'telegram' ? 'accent' : a.kind === 'links' ? 'info' : 'neutral';
        const actions = [];
        if (a.kind === 'telegram' || a.kind === 'both') {
          actions.push(
            `<button type="button" class="btn btn-xs" data-open-tg="${escapeHtml(a.name)}">بازکردن تلگرام</button>`
          );
        }
        if (a.kind === 'links' || a.kind === 'both') {
          actions.push(
            `<button type="button" class="btn btn-xs" data-open-lk="${escapeHtml(a.name)}">بازکردن لینک</button>`
          );
        }
        return `<tr>
          <td><span class="ltr-inline">${escapeHtml(a.name)}</span></td>
          <td><span class="status-pill ${kindCls}">${escapeHtml(a.kind_label)}</span></td>
          <td><span class="status-pill ${badgeCls}">${escapeHtml(a.status_label)}</span></td>
          <td>${escapeHtml(a.file_count_fa)}</td>
          <td>${escapeHtml(a.total_size_fa)}</td>
          <td>${escapeHtml(a.updated_at_fa)}</td>
          <td><div class="btn-row-group">${actions.join('')}</div></td>
        </tr>`;
      })
      .join('');

    body.querySelectorAll('[data-open-tg]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const folder = btn.dataset.openTg;
        $('tg-folder').value = folder;
        updateFolderPathPreviews();
        switchModule('telegram');
        try {
          const res = await apiFetch('/api/telegram/folder', { method: 'POST', body: { folder_name: folder } });
          setNotice('tg-notice', res.message, 'info');
          renderTelegramState(res.state);
          if (res.has_resume) switchTgTab('history');
        } catch (err) {
          setNotice('tg-notice', err.message, 'danger');
        }
      });
    });

    body.querySelectorAll('[data-open-lk]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const folder = btn.dataset.openLk;
        $('lk-folder').value = folder;
        updateFolderPathPreviews();
        switchModule('links');
        try {
          const res = await apiFetch('/api/links/folder', { method: 'POST', body: { folder_name: folder } });
          setNotice('lk-notice', res.message, 'info');
          state.lkPage = 1;
          state.lkLastRev = -1;
          renderLinksState(res.state);
          await fetchLinksList();
          if (res.state.resume) switchLkTab('history');
        } catch (err) {
          setNotice('lk-notice', err.message, 'danger');
        }
      });
    });
  }

  function updateOverviewCards(tg, lk) {
    if (tg) {
      const running = tg.archive_running || tg.analysis_running;
      $('nav-dot-tg').classList.toggle('hidden', !running);
      const badge = $('ov-tg-badge');
      badge.className = `status-pill ${running ? 'info' : tg.authorized ? 'success' : 'neutral'}`;
      badge.textContent = tg.archive_running
        ? 'در حال آرشیو'
        : tg.analysis_running
          ? 'در حال تحلیل'
          : tg.authorized
            ? 'متصل'
            : 'آماده';
      $('ov-tg-auth').textContent = tg.authorized ? 'احراز هویت شده' : tg.has_saved_session ? 'نشست آماده' : 'متصل نیست';
      $('ov-tg-msgs').textContent = tg.counts.messages_fa;
      $('ov-tg-files').textContent = tg.counts.downloaded_fa;
      $('ov-tg-status').textContent = tg.status;
      $('ov-tg-resume-hint').classList.toggle('hidden', !tg.resume);
    }
    if (lk) {
      $('nav-dot-lk').classList.toggle('hidden', !lk.busy);
      const badge = $('ov-lk-badge');
      badge.className = `status-pill ${lk.downloading ? 'accent' : lk.analyzing ? 'info' : 'neutral'}`;
      badge.textContent = lk.downloading ? 'در حال دانلود' : lk.analyzing ? 'در حال تحلیل' : 'آماده';
      $('ov-lk-total').textContent = lk.summary.total_unique_fa;
      $('ov-lk-direct').textContent = lk.summary.direct_fa;
      $('ov-lk-selected').textContent = lk.summary.selected_fa;
      $('ov-lk-status').textContent = lk.status;
      $('ov-lk-resume-hint').classList.toggle('hidden', !lk.resume);
    }
  }

  // ---------- رندر وضعیت تلگرام ----------

  function renderTelegramState(s) {
    if (!s) return;
    updateStageStrip('[data-tg-stage]', s.stage);

    $('tg-session-chip').classList.toggle('hidden', !s.has_saved_session);
    $('tg-status-text').textContent = s.status;
    $('tg-progress-pct').textContent = `${s.progress_fa}٪`;
    $('tg-progress-bar').style.width = `${Math.max(0, Math.min(100, s.progress))}%`;

    $('tg-stat-msgs').textContent = s.counts.messages_fa;
    $('tg-stat-dl').textContent = s.counts.downloaded_fa;
    $('tg-stat-skip').textContent = s.counts.skipped_fa;
    $('tg-stat-err').textContent = s.counts.errors_fa;

    // دکمه‌ها
    const busy = s.archive_running || s.analysis_running;
    $('tg-btn-send').disabled = busy || state.tgSendingCode || !s.telethon_available;
    $('tg-btn-disconnect').disabled = busy || !s.connected;
    $('tg-btn-verify-code').disabled = !s.awaiting_code || s.authorized;
    $('tg-password').disabled = !s.need_password;
    $('tg-btn-verify-password').disabled = !s.need_password;
    $('tg-btn-analyze').disabled = !s.can_analyze;
    $('tg-btn-start').disabled = !s.can_start;
    $('tg-btn-stop').disabled = !s.archive_running;
    $('tg-btn-resume').disabled = !s.can_resume;

    // پیشرفت تحلیل
    const anWrap = $('tg-analysis-progress-wrap');
    anWrap.classList.toggle('hidden', !s.analysis_running);
    $('tg-analysis-pct').textContent = `${s.analysis_progress_fa}٪`;
    $('tg-analysis-bar').style.width = `${Math.max(0, Math.min(100, s.analysis_progress))}%`;

    // خلاصه تحلیل کانال
    const anBox = $('tg-analysis-summary');
    if (s.analysis) {
      const a = s.analysis;
      const scope = a.complete ? 'گزارش کامل' : `نمونه ${a.scanned_fa} پیامی`;
      anBox.innerHTML = `
        <strong>گزارش کانال «${escapeHtml(a.title)}»</strong> (${escapeHtml(scope)})
        <div class="report-grid">
          <span>کل پیام‌ها: <b>${escapeHtml(a.total_messages_fa)}</b></span>
          <span>تحلیل‌شده: <b>${escapeHtml(a.scanned_fa)}</b></span>
          <span>دارای متن: <b>${escapeHtml(a.with_text_fa)}</b></span>
          <span>تعداد فایل: <b>${escapeHtml(a.total_files_fa)}</b></span>
          <span>حجم شناخته‌شده: <b>${escapeHtml(a.known_size_fa)}</b></span>
          <span>PDF: <b>${escapeHtml(a.pdf_count_fa)}</b> (${escapeHtml(a.pdf_size_fa)})</span>
        </div>`;
    } else if (s.analysis_running) {
      anBox.innerHTML = `<strong>در حال تحلیل فراداده کانال…</strong> ${escapeHtml(s.analysis_progress_fa)}٪`;
    } else {
      anBox.textContent = 'هنوز کانالی تحلیل نشده است.';
    }

    // جدول ترکیب محتوا
    const typeBody = $('tg-type-body');
    if (s.analysis_type_rows && s.analysis_type_rows.length) {
      typeBody.innerHTML = s.analysis_type_rows
        .map((r) => `<tr><td>${escapeHtml(r.type)}</td><td>${escapeHtml(r.count)}</td><td>${escapeHtml(r.share)}</td></tr>`)
        .join('');
    } else {
      typeBody.innerHTML = '<tr><td colspan="3" class="empty-cell">بدون داده</td></tr>';
    }

    // جدول پیشرفته پسوندها (PDF همیشه ردیف اول و هایلایت!)
    const extBody = $('tg-ext-body');
    if (s.analysis_extension_rows && s.analysis_extension_rows.length) {
      extBody.innerHTML = s.analysis_extension_rows
        .map(
          (r) =>
            `<tr class="${r.is_pdf ? 'pdf-row' : ''}"><td><span class="ltr-inline">${escapeHtml(r.extension)}</span></td><td>${escapeHtml(r.count)}</td><td>${escapeHtml(r.total_size)}</td><td>${escapeHtml(r.avg_size)}</td><td>${escapeHtml(r.share)}</td></tr>`
        )
        .join('');
    } else {
      extBody.innerHTML = '<tr><td colspan="5" class="empty-cell">بدون داده</td></tr>';
    }

    // هدف
    const goalBox = $('tg-goal-box');
    if (s.goal) {
      const g = s.goal;
      goalBox.innerHTML = `
        <strong>هدف و پیشرفت — ${escapeHtml(g.progress_fa)}٪</strong>
        <p>پیام‌ها: <b>${escapeHtml(s.counts.messages_fa)}</b> از <b>${escapeHtml(g.target_messages_fa)}</b> · فایل‌ها: <b>${escapeHtml(s.counts.downloaded_fa)}</b> از <b>${escapeHtml(g.target_files_fa)}</b><br/>حجم تقریبی هدف: <b>${escapeHtml(g.target_size_fa)}</b><br/>ترکیب: ${escapeHtml(g.composition)}</p>`;
    } else {
      goalBox.innerHTML = '<strong>هدف و پیشرفت</strong><p>پس از تحلیل کانال و شروع آرشیو، هدف اینجا نمایش داده می‌شود.</p>';
    }

    renderSteps('tg-steps-list', s.steps);

    // لینک‌های دانلود گزارش
    $('tg-export-jsonl').classList.toggle('disabled-link', !s.has_jsonl);
    $('tg-export-dl').classList.toggle('disabled-link', !s.has_download_report);

    // جدول دانلودها
    const dlBody = $('tg-downloads-body');
    if (s.downloads && s.downloads.length) {
      dlBody.innerHTML = s.downloads
        .map(
          (r) =>
            `<tr><td>${escapeHtml(r.time)}</td><td>${escapeHtml(r.message_id)}</td><td><span class="status-pill ${r.status.includes('موجود') ? 'accent' : 'success'}">${escapeHtml(r.status)}</span></td><td>${escapeHtml(r.type)}</td><td><span class="ltr-inline">${escapeHtml(r.extension)}</span></td><td>${escapeHtml(r.size)}</td><td class="cell-file" title="${escapeHtml(r.filename)}">${escapeHtml(r.filename)}</td></tr>`
        )
        .join('');
    } else {
      dlBody.innerHTML = '<tr><td colspan="7" class="empty-cell">هنوز فایلی ثبت نشده است.</td></tr>';
    }

    // کارت Resume
    const resBox = $('tg-resume-box');
    if (s.resume) {
      const rm = s.resume;
      resBox.innerHTML = `
        <p><strong>کانال:</strong> ${escapeHtml(rm.channel_title)}<br/>
        <strong>آخرین وضعیت:</strong> ${escapeHtml(rm.status)} · <strong>زمان:</strong> ${escapeHtml(rm.updated_at)}<br/>
        <strong>پیشرفت:</strong> ${escapeHtml(rm.progress_fa)}٪ · <strong>پیام:</strong> ${escapeHtml(rm.messages_fa)} · <strong>فایل:</strong> ${escapeHtml(rm.downloaded_fa)}</p>`;
    } else {
      resBox.textContent = 'کار نیمه‌تمامی در این پوشه پیدا نشد.';
    }

    // جدول تاریخچه
    const hBody = $('tg-history-body');
    if (s.history && s.history.length) {
      hBody.innerHTML = s.history
        .map(
          (r) =>
            `<tr><td>${escapeHtml(r.time)}</td><td>${escapeHtml(r.event)}</td><td>${escapeHtml(r.channel)}</td><td>${escapeHtml(r.progress)}</td><td>${escapeHtml(r.messages)}</td><td>${escapeHtml(r.files)}</td><td>${escapeHtml(r.errors)}</td><td>${escapeHtml(r.note)}</td></tr>`
        )
        .join('');
    } else {
      hBody.innerHTML = '<tr><td colspan="8" class="empty-cell">هنوز سابقه‌ای ثبت نشده است.</td></tr>';
    }

    // لاگ فنی (اسکرول خودکار فقط هنگام اضافه شدن خط جدید)
    const logEl = $('tg-log-box');
    if (s.logs.length !== state.tgLastLogLen) {
      const nearBottom = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 40;
      logEl.textContent = s.logs;
      if (nearBottom || state.tgLastLogLen === -1) logEl.scrollTop = logEl.scrollHeight;
      state.tgLastLogLen = s.logs.length;
    }
  }

  // ---------- رندر وضعیت استخراج و دانلود لینک ----------

  function renderLinksState(s) {
    if (!s) return;
    updateStageStrip('[data-lk-stage]', s.stage);

    $('lk-status-text').textContent = s.status;
    const unrList = s.unreachable_domains || [];
    const unrBanner = $('lk-unreachable-banner');
    if (unrList.length > 0) {
      if (s.proxy_active) {
        $('lk-unreachable-text').textContent =
          `دامنه ${unrList.join('، ')} از طریق پروکسی فعال نیز پاسخ نداد. ` +
          'در تب «پروکسی و اتصال» سلامت کانفیگ را تست کنید یا آن را تعویض نمایید.';
      } else {
        $('lk-unreachable-text').textContent =
          `دامنه ${unrList.join('، ')} از IP مستقیم این سرور پاسخ نداد (احتمالاً در Google Colab مسدود است). ` +
          'می‌توانید از دکمه «تنظیم پروکسی اختیاری» پروکسی را روشن کرده و دوباره ادامه دهید.';
      }
      unrBanner.classList.remove('hidden');
    } else {
      unrBanner.classList.add('hidden');
    }
    $('lk-progress-label').textContent = s.analyzing
      ? 'پیشرفت تحلیل لینک‌ها'
      : s.downloading
        ? 'پیشرفت دانلود فایل‌ها'
        : 'پیشرفت عملیات';
    $('lk-progress-pct').textContent = `${s.progress_fa}٪`;
    $('lk-progress-bar').style.width = `${Math.max(0, Math.min(100, s.progress))}%`;

    const curFile = $('lk-current-file');
    if (s.busy && s.run_stats.current_file) {
      curFile.textContent = `مورد جاری: ${s.run_stats.current_file}`;
      curFile.classList.remove('hidden');
    } else {
      curFile.classList.add('hidden');
    }

    const sum = s.summary;
    state.lkTotalUnique = Number(sum.total_unique || 0);
    state.lkDownloading = Boolean(s.downloading);
    if (state.lkTotalUnique === 0) setLkFilterDirty(false);
    $('lk-stat-uniq').textContent = sum.total_unique_fa;
    $('lk-stat-direct').textContent = sum.direct_fa;
    $('lk-stat-sel').textContent = sum.selected_fa;
    $('lk-stat-err').textContent = sum.issues_fa;

    const rs = s.run_stats;
    $('lk-dl-goal-text').textContent =
      `دانلودشده: ${rs.downloaded_fa} · موجود: ${rs.already_fa} · ردشده: ${rs.skipped_fa} · دریافت‌شده: ${rs.bytes_fa}`;

    // نوار آمار استخراج
    const ex = s.extraction;
    const exStrip = $('lk-extract-strip');
    if (ex.unique_count > 0 || ex.raw_total > 0) {
      exStrip.classList.remove('hidden');
      $('lk-ex-raw').textContent = ex.raw_total_fa;
      $('lk-ex-uniq').textContent = ex.unique_count_fa;
      $('lk-ex-dup').textContent = ex.duplicate_total_fa;
      $('lk-ex-inv').textContent = ex.invalid_count_fa;
    } else {
      exStrip.classList.add('hidden');
    }

    // وضعیت دکمه‌ها (جلوگیری از اجرای هم‌زمان عملیات ناسازگار)
    $('lk-btn-extract').disabled = s.busy;
    $('lk-btn-load-folder').disabled = s.busy;
    $('lk-btn-clear-ask').disabled = s.busy || sum.total_unique === 0;
    $('lk-btn-analyze').disabled = !s.can_analyze || sum.pending === 0;
    $('lk-btn-reanalyze').disabled = !s.can_analyze;
    $('lk-btn-stop-analyze').disabled = !s.analyzing;
    $('lk-btn-apply-filter').disabled = s.downloading || sum.total_unique === 0;
    $('lk-btn-download').disabled = !s.can_download;
    $('lk-btn-stop-dl').disabled = !s.downloading;
    $('lk-btn-resume').disabled = !s.can_resume;

    // خلاصه انتخاب‌ها (در صورت عدم وجود تغییر در حال ارسال)
    if (state.lkPendingToggles.size === 0) {
      updateSelectionSummaryText(sum);
    }

    // گزارش تحلیل
    const anBox = $('lk-analysis-summary');
    if (sum.total_unique > 0) {
      anBox.innerHTML = `
        <strong>خلاصه پوشه «${escapeHtml(s.folder_name)}»</strong>
        <div class="report-grid">
          <span>یکتا: <b>${escapeHtml(sum.total_unique_fa)}</b></span>
          <span>تکراری ادغام‌شده: <b>${escapeHtml(ex.duplicate_total_fa)}</b></span>
          <span>تحلیل‌شده: <b>${escapeHtml(sum.analyzed_fa)}</b></span>
          <span>در انتظار: <b>${escapeHtml(sum.pending_fa)}</b></span>
          <span>فایل مستقیم: <b>${escapeHtml(sum.direct_fa)}</b></span>
          <span>صفحه وب: <b>${escapeHtml(sum.webpage_fa)}</b></span>
          <span>خطا/محدود: <b>${escapeHtml(sum.issues_fa)}</b></span>
          <span>حجم کل شناخته‌شده: <b>${escapeHtml(sum.known_size_fa)}</b></span>
          <span>PDF: <b>${escapeHtml(sum.pdf_count_fa)}</b> (${escapeHtml(sum.pdf_size_fa)})</span>
        </div>`;
    } else {
      anBox.textContent = 'هنوز لینکی استخراج یا تحلیل نشده است.';
    }

    // جدول دسته‌بندی وضعیت‌ها (قابل کلیک برای فیلتر)
    const stBody = $('lk-status-body');
    if (s.status_rows && s.status_rows.length) {
      stBody.innerHTML = s.status_rows
        .map(
          (r) =>
            `<tr data-filter-status="${escapeHtml(r.key)}" title="کلیک برای فیلتر جدول"><td><span class="status-pill ${statusTone(r.key)}">${escapeHtml(r.label)}</span></td><td>${escapeHtml(r.count)}</td><td>${escapeHtml(r.share)}</td></tr>`
        )
        .join('');
      stBody.querySelectorAll('[data-filter-status]').forEach((tr) => {
        tr.addEventListener('click', () => {
          $('lk-status-filter').value = tr.dataset.filterStatus;
          state.lkPage = 1;
          updateBulkSelectLabels();
          fetchLinksList();
          $('lk-links-body').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        });
      });
    } else {
      stBody.innerHTML = '<tr><td colspan="3" class="empty-cell">بدون داده</td></tr>';
    }

    // جدول پیشرفته پسوندها — PDF همیشه ردیف نخست و هایلایت!
    const extBody = $('lk-ext-body');
    if (s.extension_rows && s.extension_rows.length) {
      extBody.innerHTML = s.extension_rows
        .map(
          (r) =>
            `<tr class="${r.is_pdf ? 'pdf-row' : ''}" data-filter-ext="${escapeHtml(r.raw_extension)}" title="کلیک برای فیلتر جدول"><td><span class="ltr-inline">${escapeHtml(r.extension)}</span></td><td>${escapeHtml(r.count)}</td><td>${escapeHtml(r.total_size)}</td><td>${escapeHtml(r.avg_size)}</td><td>${escapeHtml(r.share)}</td></tr>`
        )
        .join('');
      extBody.querySelectorAll('[data-filter-ext]').forEach((tr) => {
        tr.addEventListener('click', () => {
          const val = tr.dataset.filterExt;
          const sel = $('lk-ext-filter');
          if (val === 'بدون پسوند') {
            sel.value = 'none';
          } else {
            ensureSelectOption(sel, val, val.toUpperCase());
            sel.value = val;
          }
          state.lkPage = 1;
          updateBulkSelectLabels();
          fetchLinksList();
          $('lk-links-body').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        });
      });
    } else {
      extBody.innerHTML = '<tr><td colspan="5" class="empty-cell">بدون داده</td></tr>';
    }

    // به‌روزرسانی پسوندهای کشف‌شده در چیپ‌ها و dropdown فیلتر (فقط اگر تغییر کرد!)
    const discKey = (s.discovered_extensions || []).join(',');
    if (discKey !== state.lkDiscoveredExts.join(',')) {
      state.lkDiscoveredExts = s.discovered_extensions || [];
      renderExtensionChips('lk-ext-chips', state.lkSelectedExts, state.lkDiscoveredExts);
      const extSel = $('lk-ext-filter');
      const curVal = extSel.value;
      extSel.innerHTML =
        '<option value="all">همه پسوندها</option><option value=".pdf">.PDF</option>' +
        state.lkDiscoveredExts
          .filter((e) => e !== 'pdf')
          .map((e) => `<option value=".${escapeHtml(e)}">.${escapeHtml(e.toUpperCase())}</option>`)
          .join('') +
        '<option value="none">بدون پسوند</option>';
      extSel.value = curVal || 'all';
      if (!extSel.value) extSel.value = 'all';
    }

    renderSteps('lk-steps-list', s.steps);

    // لینک دانلود گزارش
    $('lk-export-dl').classList.toggle('disabled-link', !s.has_download_report);

    // جدول دانلودها
    const dlBody = $('lk-downloads-body');
    if (s.downloads && s.downloads.length) {
      dlBody.innerHTML = s.downloads
        .map(
          (r) =>
            `<tr><td>${escapeHtml(r.time)}</td><td>${escapeHtml(r.link_id_fa)}</td><td><span class="status-pill ${statusTone(r.status_code)}">${escapeHtml(r.status)}</span></td><td><span class="ltr-inline">${escapeHtml(r.extension)}</span></td><td>${escapeHtml(r.size_display)}</td><td class="cell-file" title="${escapeHtml(r.filename)}">${escapeHtml(r.filename)}</td><td><span class="ltr-inline">${escapeHtml(r.domain)}</span></td><td>${escapeHtml(r.error || '—')}</td></tr>`
        )
        .join('');
    } else {
      dlBody.innerHTML = '<tr><td colspan="8" class="empty-cell">هنوز دانلودی ثبت نشده است.</td></tr>';
    }

    // کارت Resume
    const resBox = $('lk-resume-box');
    if (s.resume) {
      const rm = s.resume;
      resBox.innerHTML = `
        <p><strong>پوشه:</strong> <span class="ltr-inline">${escapeHtml(rm.folder_name)}</span><br/>
        <strong>عملیات ناتمام:</strong> ${escapeHtml(rm.mode_label)} (${escapeHtml(rm.status)})<br/>
        <strong>زمان ذخیره:</strong> ${escapeHtml(rm.updated_at)}<br/>
        <strong>پیشرفت:</strong> ${escapeHtml(rm.progress_fa)}٪ (${escapeHtml(rm.done_fa)} از ${escapeHtml(rm.total_fa)}) · <strong>آماده:</strong> ${escapeHtml(rm.downloaded_fa)}</p>`;
    } else {
      resBox.textContent = 'کار نیمه‌تمامی در این پوشه پیدا نشد.';
    }

    // جدول تاریخچه
    const hBody = $('lk-history-body');
    if (s.history && s.history.length) {
      hBody.innerHTML = s.history
        .map(
          (r) =>
            `<tr><td>${escapeHtml(r.time)}</td><td>${escapeHtml(r.event)}</td><td>${escapeHtml(r.mode)}</td><td>${escapeHtml(r.progress)}</td><td>${escapeHtml(r.done_total)}</td><td>${escapeHtml(r.downloaded)}</td><td>${escapeHtml(r.errors)}</td><td>${escapeHtml(r.note)}</td></tr>`
        )
        .join('');
    } else {
      hBody.innerHTML = '<tr><td colspan="8" class="empty-cell">هنوز سابقه‌ای ثبت نشده است.</td></tr>';
    }

    // لاگ فنی (سانسورشده)
    const logEl = $('lk-log-box');
    if (s.logs.length !== state.lkLastLogLen) {
      const nearBottom = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 40;
      logEl.textContent = s.logs;
      if (nearBottom || state.lkLastLogLen === -1) logEl.scrollTop = logEl.scrollHeight;
      state.lkLastLogLen = s.logs.length;
    }

    // مهم: فقط وقتی links_revision عوض شده باشد (استخراج/تحلیل/فیلتر جدید) ردیف‌ها را بازخوانی کن؛
    // بنابراین Timer هرگز چک‌باکس‌های انتخاب‌شده کاربر را بازنویسی یا پاک نمی‌کند!
    if (state.activeModule === 'links' && s.links_revision !== state.lkLastRev) {
      state.lkLastRev = s.links_revision;
      fetchLinksList();
    }
  }

  function ensureSelectOption(selectEl, value, label) {
    const exists = Array.from(selectEl.options).some((o) => o.value === value);
    if (!exists) {
      const opt = document.createElement('option');
      opt.value = value;
      opt.textContent = label;
      selectEl.appendChild(opt);
    }
  }

  function updateBulkSelectLabels() {
    const search = $('lk-search').value.trim();
    const st = $('lk-status-filter').value;
    const ext = $('lk-ext-filter').value;
    const hasFilter = Boolean(search) || st !== 'all' || ext !== 'all';
    const allBtn = $('lk-sel-all');
    const dirBtn = $('lk-sel-direct');
    if (!hasFilter) {
      allBtn.textContent = 'انتخاب همه';
      dirBtn.textContent = 'انتخاب مستقیم‌ها';
      return;
    }
    if (ext !== 'all' && !search && st === 'all') {
      const extLbl = ext === 'none' ? 'بدون پسوند' : ext.toUpperCase();
      allBtn.textContent = `انتخاب همه (${extLbl})`;
      dirBtn.textContent = `مستقیم‌های (${extLbl})`;
    } else {
      allBtn.textContent = 'انتخاب همه (فیلترشده)';
      dirBtn.textContent = 'مستقیم‌های (فیلترشده)';
    }
  }

  function updateSelectionSummaryText(sum) {
    state.lkLastSummary = sum;
    const unk = sum.selected_unknown > 0 ? ` (+${sum.selected_unknown_fa} حجم نامشخص)` : '';
    const extEntries = Object.entries(sum.selected_ext_counts || {}).filter(([, c]) => Number(c) > 0);
    let breakdown = '';
    if (extEntries.length > 0) {
      const top = extEntries.slice(0, 4).map(([k, c]) => `${k === 'بدون پسوند' ? 'بدون پسوند' : k.toUpperCase()}: ${faDigits(c)}`);
      if (extEntries.length > 4) {
        const restCount = extEntries.slice(4).reduce((acc, [, c]) => acc + Number(c), 0);
        top.push(`+${faDigits(restCount)} دیگر`);
      }
      breakdown = ` (${top.join('، ')})`;
    }
    $('lk-selection-summary').textContent =
      `${sum.selected_fa} لینک انتخاب‌شده${breakdown} · حجم شناخته‌شده: ${sum.selected_size_fa}${unk}`;
    refreshLkMismatchBanner(false);
  }

  // ---------- جدول تعاملی لینک‌ها (با حفظ انتخاب‌ها) ----------

  async function fetchLinksList() {
    const params = new URLSearchParams({
      search: $('lk-search').value.trim(),
      status: $('lk-status-filter').value,
      extension: $('lk-ext-filter').value,
      only_selected: $('lk-only-selected').checked ? 'true' : 'false',
      page: String(state.lkPage),
      page_size: String(state.lkPageSize),
    });
    try {
      const data = await apiFetch(`/api/links/list?${params.toString()}`);
      state.lkLastRev = data.links_revision;
      state.lkCurrentRows = data.items || [];
      renderLinksTable(data);
    } catch (e) {}
  }

  function renderLinksTable(data) {
    const body = $('lk-links-body');
    const items = data.items || [];
    if (!items.length) {
      body.innerHTML = '<tr><td colspan="11" class="empty-cell">لینکی مطابق این فیلتر پیدا نشد.</td></tr>';
      $('lk-check-page').checked = false;
      $('lk-pagination').classList.add('hidden');
      return;
    }

    body.innerHTML = items
      .map((item) => {
        // اگر کاربر همین لحظه این ردیف را کلیک کرده، مقدار محلی اولویت دارد تا انتخاب هرگز نپرد
        const isSelected = state.lkPendingToggles.has(item.id)
          ? state.lkPendingToggles.get(item.id)
          : item.selected;

        const disabledCb = item.status === 'blocked_ssrf' || item.status === 'tls_error';
        const dupBadge =
          item.duplicate_count > 1
            ? `<span class="status-pill warning">×${escapeHtml(item.duplicate_fa)}</span>`
            : `<span class="muted-line">${escapeHtml(item.duplicate_fa)}</span>`;
        const extBadge = item.is_pdf
          ? `<span class="status-pill accent ltr-inline">${escapeHtml(item.extension)}</span>`
          : `<span class="ltr-inline">${escapeHtml(item.extension)}</span>`;

        const notes = [];
        if (item.dl_status_label) {
          const dlCls = ['downloaded', 'resumed', 'already'].includes(item.dl_status) ? 'dl-ok' : 'err';
          notes.push(`<span class="cell-note ${dlCls}">دانلود: ${escapeHtml(item.dl_status_label)}</span>`);
        }
        if (item.warning) {
          notes.push(`<span class="cell-note">⚠ ${escapeHtml(item.warning)}</span>`);
        }
        if (item.error) {
          notes.push(`<span class="cell-note err">${escapeHtml(item.error)}</span>`);
        }

        return `<tr class="${isSelected ? 'row-selected' : ''}" data-row-id="${item.id}">
          <td class="col-check">
            <input type="checkbox" class="lk-row-cb" data-id="${item.id}" ${isSelected ? 'checked' : ''} ${disabledCb ? 'disabled' : ''} aria-label="انتخاب ردیف ${escapeHtml(item.order_fa)}" />
          </td>
          <td>${escapeHtml(item.order_fa)}</td>
          <td><span class="status-pill ${statusTone(item.status)}">${escapeHtml(item.status_label)}</span></td>
          <td>${extBadge}</td>
          <td class="cell-file" title="${escapeHtml(item.filename)}">${escapeHtml(item.filename)}</td>
          <td>${escapeHtml(item.size_fa)}</td>
          <td><span class="ltr-inline">${escapeHtml(item.domain)}</span></td>
          <td><span class="ltr-inline">${escapeHtml(item.mime_type)}</span></td>
          <td>${dupBadge}</td>
          <td>${escapeHtml(item.status_code_fa)}</td>
          <td class="cell-url">
            <div class="url-line">
              <span class="url-text" title="${escapeHtml(item.url_safe)}">${escapeHtml(item.url_safe)}</span>
              <button type="button" class="copy-btn" data-copy-url="${escapeHtml(item.url_safe)}" title="کپی نشانی سانسورشده">کپی</button>
            </div>
            ${notes.join('')}
          </td>
        </tr>`;
      })
      .join('');

    // چک‌باکس‌های ردیف
    body.querySelectorAll('.lk-row-cb').forEach((cb) => {
      cb.addEventListener('change', async () => {
        const id = Number(cb.dataset.id);
        const checked = cb.checked;
        const tr = cb.closest('tr');
        if (tr) tr.classList.toggle('row-selected', checked);
        state.lkPendingToggles.set(id, checked);
        syncHeaderCheckbox();

        try {
          const res = await apiFetch('/api/links/selection', {
            method: 'PATCH',
            body: { ids: [id], selected: checked, mode: 'ids' },
          });
          if (state.lkPendingToggles.get(id) === checked) {
            state.lkPendingToggles.delete(id);
          }
          if (res.summary) {
            updateSelectionSummaryText(res.summary);
            $('lk-stat-sel').textContent = res.summary.selected_fa;
            $('lk-btn-download').disabled = res.summary.selected === 0;
          }
        } catch (err) {
          state.lkPendingToggles.delete(id);
          cb.checked = !checked;
          if (tr) tr.classList.toggle('row-selected', !checked);
          setNotice('lk-notice', err.message, 'danger');
        }
      });
    });

    // دکمه کپی URL سانسورشده
    body.querySelectorAll('.copy-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const txt = btn.dataset.copyUrl || '';
        try {
          await navigator.clipboard.writeText(txt);
          const prev = btn.textContent;
          btn.textContent = '✓';
          setTimeout(() => { btn.textContent = prev; }, 1100);
        } catch (e) {}
      });
    });

    syncHeaderCheckbox();

    // صفحه‌بندی
    const pag = $('lk-pagination');
    if (data.total_pages > 1) {
      pag.classList.remove('hidden');
      $('lk-page-info').textContent = `صفحه ${data.page_fa} از ${data.total_pages_fa} (${data.total_fa} مورد)`;
      $('lk-page-prev').disabled = data.page <= 1;
      $('lk-page-next').disabled = data.page >= data.total_pages;
    } else {
      pag.classList.add('hidden');
    }
  }

  function syncHeaderCheckbox() {
    const cbs = Array.from(document.querySelectorAll('#lk-links-body .lk-row-cb:not(:disabled)'));
    const hdr = $('lk-check-page');
    if (!cbs.length) {
      hdr.checked = false;
      hdr.indeterminate = false;
      return;
    }
    const checkedCount = cbs.filter((c) => c.checked).length;
    hdr.checked = checkedCount === cbs.length;
    hdr.indeterminate = checkedCount > 0 && checkedCount < cbs.length;
  }

  // ---------- رویدادهای تلگرام ----------

  function bindTelegramEvents() {
    $('tg-btn-send').addEventListener('click', async () => {
      state.tgSendingCode = true;
      $('tg-btn-send').disabled = true;
      // کادر کد فوراً باز و آماده می‌ماند تا در شبکه کند کاربر معطل نشود
      $('tg-code').value = '';
      $('tg-code').disabled = false;
      setNotice('tg-notice', 'در حال اتصال به تلگرام و درخواست کد… کادر کد آماده است.', 'info');

      try {
        const res = await apiFetch('/api/telegram/send-code', {
          method: 'POST',
          body: {
            api_id: asciiDigits($('tg-api-id').value).trim(),
            api_hash: $('tg-api-hash').value.trim(),
            phone: asciiDigits($('tg-phone').value).trim(),
            folder_name: $('tg-folder').value.trim() || 'Telegram_Archive',
          },
        });
        setNotice('tg-notice', res.message, 'success');
        renderTelegramState(res.state);
        if (!res.authorized) $('tg-code').focus();
      } catch (err) {
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      } finally {
        state.tgSendingCode = false;
        pollNow();
      }
    });

    $('tg-btn-inspect-folder').addEventListener('click', async () => {
      try {
        const folder = $('tg-folder').value.trim() || 'Telegram_Archive';
        const res = await apiFetch('/api/telegram/folder', { method: 'POST', body: { folder_name: folder } });
        setNotice('tg-notice', res.message, res.has_resume ? 'warning' : 'info');
        renderTelegramState(res.state);
      } catch (err) {
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('tg-btn-verify-code').addEventListener('click', async () => {
      const btn = $('tg-btn-verify-code');
      btn.disabled = true;
      setNotice('tg-notice', 'در حال بررسی کد ورود…', 'info');
      try {
        const res = await apiFetch('/api/telegram/verify-code', {
          method: 'POST',
          body: { code: asciiDigits($('tg-code').value) },
        });
        setNotice('tg-notice', res.message, 'success');
        renderTelegramState(res.state);
        if (res.need_password) $('tg-password').focus();
      } catch (err) {
        btn.disabled = false;
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('tg-btn-verify-password').addEventListener('click', async () => {
      const btn = $('tg-btn-verify-password');
      btn.disabled = true;
      setNotice('tg-notice', 'در حال بررسی رمز دومرحله‌ای…', 'info');
      try {
        const res = await apiFetch('/api/telegram/verify-password', {
          method: 'POST',
          body: { password: $('tg-password').value },
        });
        $('tg-password').value = '';
        setNotice('tg-notice', res.message, 'success');
        renderTelegramState(res.state);
      } catch (err) {
        btn.disabled = false;
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('tg-btn-analyze').addEventListener('click', async () => {
      $('tg-btn-analyze').disabled = true;
      try {
        const res = await apiFetch('/api/telegram/analyze', {
          method: 'POST',
          body: {
            channel: $('tg-channel').value.trim(),
            scan_limit: $('tg-scan-limit').value,
          },
        });
        setNotice('tg-notice', res.message, 'info');
        renderTelegramState(res.state);
      } catch (err) {
        $('tg-btn-analyze').disabled = false;
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('tg-unlimited').addEventListener('change', () => {
      $('tg-max-mb').disabled = $('tg-unlimited').checked;
    });

    $('tg-btn-start').addEventListener('click', async () => {
      $('tg-btn-start').disabled = true;
      try {
        const res = await apiFetch('/api/telegram/start', {
          method: 'POST',
          body: {
            selected_extensions: Array.from(state.tgSelectedExts),
            custom_extensions: $('tg-custom-ext').value.trim(),
            unlimited: $('tg-unlimited').checked,
            min_mb: asciiDigits($('tg-min-mb').value),
            max_mb: asciiDigits($('tg-max-mb').value),
          },
        });
        setNotice('tg-notice', res.message, 'success');
        renderTelegramState(res.state);
      } catch (err) {
        $('tg-btn-start').disabled = false;
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('tg-btn-stop').addEventListener('click', async () => {
      $('tg-btn-stop').disabled = true;
      try {
        const res = await apiFetch('/api/telegram/stop', { method: 'POST' });
        setNotice('tg-notice', res.message, 'warning');
        renderTelegramState(res.state);
      } catch (err) {
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('tg-btn-resume').addEventListener('click', async () => {
      $('tg-btn-resume').disabled = true;
      try {
        const res = await apiFetch('/api/telegram/resume', { method: 'POST' });
        setNotice('tg-notice', res.message, 'info');
        renderTelegramState(res.state);
        switchTgTab('dashboard');
      } catch (err) {
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('tg-btn-disconnect').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/telegram/disconnect', { method: 'POST' });
        setNotice('tg-notice', res.message, 'info');
        renderTelegramState(res.state);
      } catch (err) {
        setNotice('tg-notice', `خطا: ${err.message}`, 'danger');
      }
    });
  }

  // ---------- رویدادهای استخراج و دانلود لینک ----------

  function bindLinksEvents() {
    $('lk-btn-sample').addEventListener('click', () => {
      $('lk-input-text').value = SAMPLE_MESSY_TEXT;
      setNotice('lk-notice', 'متن نمونه درج شد؛ اکنون «استخراج لینک‌ها» را بزنید.', 'info');
    });

    async function uploadTextFile(file) {
      if (!file) return;
      const fd = new FormData();
      fd.append('file', file);
      fd.append('folder_name', $('lk-folder').value.trim() || 'Link_Archive');
      fd.append('append', $('lk-append').checked ? 'true' : 'false');
      setNotice('lk-notice', `در حال استخراج آفلاین لینک‌ها از فایل «${file.name}»…`, 'info');
      try {
        const res = await apiFetch('/api/links/extract-file', { method: 'POST', body: fd });
        setNotice('lk-notice', res.message, 'success');
        state.lkPage = 1;
        state.lkLastRev = -1;
        renderLinksState(res.state);
        await fetchLinksList();
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      }
    }

    $('lk-file-input').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) uploadTextFile(file);
      e.target.value = '';
    });

    // کشیدن و رهاکردن فایل متنی روی کارت ۱
    const dropzone = $('lk-dropzone');
    ['dragenter', 'dragover'].forEach((ev) => {
      dropzone.addEventListener(ev, (e) => {
        e.preventDefault();
        dropzone.classList.add('drag-over');
      });
    });
    ['dragleave', 'drop'].forEach((ev) => {
      dropzone.addEventListener(ev, (e) => {
        e.preventDefault();
        dropzone.classList.remove('drag-over');
      });
    });
    dropzone.addEventListener('drop', (e) => {
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) uploadTextFile(file);
    });

    $('lk-btn-load-folder').addEventListener('click', async () => {
      try {
        const folder = $('lk-folder').value.trim() || 'Link_Archive';
        const res = await apiFetch('/api/links/folder', { method: 'POST', body: { folder_name: folder } });
        setNotice('lk-notice', res.message, res.state.resume ? 'warning' : 'info');
        state.lkPage = 1;
        state.lkLastRev = -1;
        renderLinksState(res.state);
        await fetchLinksList();
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('lk-btn-extract').addEventListener('click', async () => {
      const btn = $('lk-btn-extract');
      btn.disabled = true;
      $('lk-clear-confirm').classList.add('hidden');
      try {
        const res = await apiFetch('/api/links/extract', {
          method: 'POST',
          body: {
            text: $('lk-input-text').value,
            folder_name: $('lk-folder').value.trim() || 'Link_Archive',
            append: $('lk-append').checked,
          },
        });
        setNotice('lk-notice', res.message, 'success');
        state.lkPage = 1;
        state.lkLastRev = -1;
        renderLinksState(res.state);
        await fetchLinksList();
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      } finally {
        btn.disabled = false;
      }
    });

    // پاک‌کردن نتایج با تأیید درون‌خطی (بدون Modal)
    $('lk-btn-clear-ask').addEventListener('click', () => {
      $('lk-clear-delete-files').checked = false;
      $('lk-clear-confirm').classList.toggle('hidden');
    });

    $('lk-btn-clear-no').addEventListener('click', () => {
      $('lk-clear-confirm').classList.add('hidden');
    });

    $('lk-btn-clear-yes').addEventListener('click', async () => {
      const delFiles = $('lk-clear-delete-files').checked;
      $('lk-clear-confirm').classList.add('hidden');
      try {
        const res = await apiFetch('/api/links/clear', {
          method: 'POST',
          body: { confirmed: true, delete_files: delFiles },
        });
        state.lkPendingToggles.clear();
        state.lkPage = 1;
        state.lkLastRev = -1;
        setNotice('lk-notice', res.message, 'warning');
        renderLinksState(res.state);
        await fetchLinksList();
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    async function triggerAnalysis(reanalyzeAll) {
      $('lk-btn-analyze').disabled = true;
      $('lk-btn-reanalyze').disabled = true;
      try {
        const res = await apiFetch('/api/links/analyze', {
          method: 'POST',
          body: {
            reanalyze_all: reanalyzeAll,
            concurrency: asciiDigits($('lk-conc').value),
            timeout: asciiDigits($('lk-timeout').value),
            max_redirects: asciiDigits($('lk-redirects').value),
          },
        });
        setNotice('lk-notice', res.message, 'info');
        renderLinksState(res.state);
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
        pollNow();
      }
    }

    $('lk-btn-analyze').addEventListener('click', () => triggerAnalysis(false));
    $('lk-btn-reanalyze').addEventListener('click', () => triggerAnalysis(true));

    async function triggerStop() {
      $('lk-btn-stop-analyze').disabled = true;
      $('lk-btn-stop-dl').disabled = true;
      try {
        const res = await apiFetch('/api/links/stop', { method: 'POST' });
        setNotice('lk-notice', res.message, 'warning');
        renderLinksState(res.state);
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      }
    }

    $('lk-btn-stop-analyze').addEventListener('click', triggerStop);
    $('lk-btn-stop-dl').addEventListener('click', triggerStop);

    $('lk-unlimited').addEventListener('change', () => {
      $('lk-max-mb').disabled = $('lk-unlimited').checked;
      setLkFilterDirty(true);
    });

    ['lk-custom-ext', 'lk-min-mb', 'lk-max-mb'].forEach((id) => {
      $(id).addEventListener('input', () => {
        setLkFilterDirty(true);
        if (id === 'lk-custom-ext') {
          state.lkMismatchDismissedKey = '';
          refreshLkMismatchBanner(false);
        }
      });
    });

    ['lk-include-unknown', 'lk-direct-only'].forEach((id) => {
      $(id).addEventListener('change', () => setLkFilterDirty(true));
    });

    $('lk-btn-apply-filter').addEventListener('click', () => applyLkFilterNow(''));

    // کنترل‌های فیلتر جدول
    $('lk-search').addEventListener('input', () => {
      updateBulkSelectLabels();
      clearTimeout(state.searchDebounce);
      state.searchDebounce = setTimeout(() => {
        state.lkPage = 1;
        fetchLinksList();
      }, 220);
    });

    $('lk-status-filter').addEventListener('change', () => {
      state.lkPage = 1;
      updateBulkSelectLabels();
      fetchLinksList();
    });

    $('lk-ext-filter').addEventListener('change', () => {
      state.lkPage = 1;
      updateBulkSelectLabels();
      fetchLinksList();
    });

    $('lk-only-selected').addEventListener('change', () => {
      state.lkPage = 1;
      fetchLinksList();
    });

    // انتخاب گروهی (با احترام به فیلتر فعال جدول برای all و direct؛ لغو همه همیشه کل انتخاب‌ها را پاک می‌کند)
    async function bulkSelect(mode) {
      const payload = { mode };
      if (mode === 'all' || mode === 'direct') {
        payload.search = $('lk-search').value.trim();
        payload.status_filter = $('lk-status-filter').value;
        payload.extension_filter = $('lk-ext-filter').value;
      }
      try {
        const res = await apiFetch('/api/links/selection', {
          method: 'PATCH',
          body: payload,
        });
        state.lkPendingToggles.clear();
        state.lkMismatchDismissedKey = '';
        if (res.summary) {
          updateSelectionSummaryText(res.summary);
          $('lk-stat-sel').textContent = res.summary.selected_fa;
          $('lk-btn-download').disabled = res.summary.selected === 0;
        }
        if (mode === 'none') {
          setNotice('lk-notice', 'انتخاب همه لینک‌ها لغو شد.', 'info');
        } else {
          const scopeTxt = res.filtered ? ' (مطابق فیلتر فعال جدول)' : ' (از کل فهرست)';
          setNotice('lk-notice', `${faDigits(res.selected_count)} لینک انتخاب شدند${scopeTxt}.`, res.selected_count > 0 ? 'info' : 'warning');
        }
        await fetchLinksList();
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      }
    }

    $('lk-sel-all').addEventListener('click', () => bulkSelect('all'));
    $('lk-sel-direct').addEventListener('click', () => bulkSelect('direct'));
    $('lk-sel-none').addEventListener('click', () => bulkSelect('none'));

    $('lk-check-page').addEventListener('change', async () => {
      const checked = $('lk-check-page').checked;
      const cbs = Array.from(document.querySelectorAll('#lk-links-body .lk-row-cb:not(:disabled)'));
      const ids = cbs.map((c) => Number(c.dataset.id));
      if (!ids.length) return;
      cbs.forEach((c) => {
        c.checked = checked;
        c.closest('tr')?.classList.toggle('row-selected', checked);
        state.lkPendingToggles.set(Number(c.dataset.id), checked);
      });
      try {
        const res = await apiFetch('/api/links/selection', {
          method: 'PATCH',
          body: { ids, selected: checked, mode: 'ids' },
        });
        ids.forEach((id) => state.lkPendingToggles.delete(id));
        if (res.summary) {
          updateSelectionSummaryText(res.summary);
          $('lk-stat-sel').textContent = res.summary.selected_fa;
          $('lk-btn-download').disabled = res.summary.selected === 0;
        }
      } catch (err) {
        ids.forEach((id) => state.lkPendingToggles.delete(id));
        await fetchLinksList();
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      }
    });

    $('lk-page-prev').addEventListener('click', () => {
      if (state.lkPage > 1) {
        state.lkPage -= 1;
        fetchLinksList();
      }
    });
    $('lk-page-next').addEventListener('click', () => {
      state.lkPage += 1;
      fetchLinksList();
    });

    async function startLkDownload(enforceExtFilter) {
      $('lk-btn-download').disabled = true;
      $('lk-dl-mismatch-box').classList.add('hidden');
      const allowedSet = getActiveLkAllowedExts();
      const shouldEnforce = Boolean(enforceExtFilter && allowedSet.size > 0 && !allowedSet.has('*'));
      try {
        const res = await apiFetch('/api/links/download', {
          method: 'POST',
          body: {
            concurrency: asciiDigits($('lk-dl-conc').value),
            timeout: Math.max(15, Number(asciiDigits($('lk-timeout').value)) || 30),
            max_redirects: asciiDigits($('lk-redirects').value),
            min_mb: asciiDigits($('lk-min-mb').value),
            max_mb: asciiDigits($('lk-max-mb').value),
            unlimited: $('lk-unlimited').checked,
            direct_only: $('lk-direct-only').checked,
            only_incomplete: false,
            selected_extensions: Array.from(state.lkSelectedExts),
            custom_extensions: $('lk-custom-ext').value.trim(),
            enforce_extension_filter: shouldEnforce,
          },
        });
        setNotice('lk-notice', res.message, 'success');
        renderLinksState(res.state);
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
        pollNow();
      }
    }

    // شروع دانلود انتخاب‌شده‌ها (با محافظ درون‌خطی در برابر مغایرت پسوند)
    $('lk-btn-download').addEventListener('click', async () => {
      const mismatch = computeLkSelectionMismatch(state.lkLastSummary);
      if (mismatch.hasMismatch) {
        state.lkMismatchDismissedKey = '';
        refreshLkMismatchBanner(true);
        $('lk-dl-mismatch-box').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        setNotice(
          'lk-notice',
          `دانلود متوقف ماند: ${faDigits(mismatch.mismatchCount)} لینک انتخاب‌شده خارج از فیلتر (${mismatch.allowedLabel}) هستند. یکی از گزینه‌های نوار هشدار را انتخاب کنید.`,
          'warning'
        );
        return;
      }
      await startLkDownload(true);
    });

    $('lk-btn-dl-only-filtered').addEventListener('click', async () => {
      const res = await applyLkFilterNow('');
      if (!res) return;
      if (res.selected_count > 0) {
        await startLkDownload(true);
      } else {
        const lbl = formatAllowedExtsLabel(getActiveLkAllowedExts());
        setNotice(
          'lk-notice',
          `هیچ لینکی با پسوند ${lbl} پیدا نشد؛ دانلودی انجام نشد (برای لینک‌های بدون پسوند یا کوتاه، ابتدا «تحلیل لینک‌ها» را بزنید).`,
          'warning'
        );
      }
    });

    $('lk-btn-dl-anyway').addEventListener('click', async () => {
      await startLkDownload(false);
    });

    $('lk-btn-dl-cancel-mismatch').addEventListener('click', () => {
      const box = $('lk-dl-mismatch-box');
      state.lkMismatchDismissedKey = box.dataset.sig || '';
      box.classList.add('hidden');
    });

    // ادامه کار قبلی
    $('lk-btn-resume').addEventListener('click', async () => {
      $('lk-btn-resume').disabled = true;
      try {
        const res = await apiFetch('/api/links/resume', { method: 'POST' });
        setNotice('lk-notice', res.message, 'info');
        renderLinksState(res.state);
        switchLkTab('analyze');
      } catch (err) {
        setNotice('lk-notice', `خطا: ${err.message}`, 'danger');
      }
    });
  }

  // ---------- رندر و رویدادهای تب پروکسی و اتصال ----------

  function renderProxyState(ps) {
    if (!ps) return;
    state.pxState = ps;

    const activeForLinks = Boolean(ps.active_for_links);
    const running = Boolean(ps.running);
    const configured = Boolean(ps.configured);
    const proto = (ps.parsed_safe && ps.parsed_safe.protocol) ? ps.parsed_safe.protocol : '';

    // نقطه زنده روی تب اصلی
    const navDot = $('nav-dot-px');
    if (navDot) navDot.classList.toggle('hidden', !running);

    // چیپ وضعیت در نمای کلی و در تب استخراج لینک
    const ovPill = $('ov-proxy-pill');
    const ovText = $('ov-proxy-pill-text');
    const lkPill = $('lk-proxy-pill');
    const lkText = $('lk-proxy-pill-text');
    if (ovPill && ovText) {
      ovPill.classList.toggle('is-active', activeForLinks);
      ovPill.classList.toggle('is-warn', running && !activeForLinks);
      ovText.textContent = activeForLinks
        ? `پروکسی فعال (${proto || 'روشن'})`
        : running
          ? 'پروکسی روشن (اعمال روی لینک خاموش)'
          : 'مستقیم (پروکسی خاموش)';
    }
    if (lkPill && lkText) {
      lkPill.classList.toggle('is-active', activeForLinks);
      lkPill.classList.toggle('is-warn', running && !activeForLinks);
      lkText.textContent = activeForLinks
        ? `پروکسی: فعال (${proto || 'روشن'})`
        : running
          ? 'پروکسی: روشن (غیرفعال برای لینک)'
          : 'پروکسی: خاموش';
    }

    // تاگل و بج وضعیت
    const sw = $('px-toggle-switch');
    const pill = $('px-status-pill');
    if (sw) {
      sw.setAttribute('aria-checked', running ? 'true' : 'false');
      sw.disabled = state.pxBusy || Boolean(ps.xray_installing);
    }
    if (pill) {
      pill.className = `status-pill ${activeForLinks ? 'success' : running ? 'warning' : 'neutral'}`;
      pill.textContent = activeForLinks ? 'فعال' : running ? 'روشن (بدون اعمال)' : 'خاموش';
    }

    const statusBox = $('px-status-text');
    if (statusBox) statusBox.textContent = ps.status_text || 'خاموش — اتصال مستقیم فعال است.';

    const errBox = $('px-error-box');
    if (errBox) {
      if (ps.last_error) {
        errBox.textContent = ps.last_error;
        errBox.classList.remove('hidden');
      } else {
        errBox.textContent = '';
        errBox.classList.add('hidden');
      }
    }

    const applyCb = $('px-apply-links');
    if (applyCb && !state.pxBusy) {
      applyCb.checked = Boolean(ps.apply_to_links);
    }

    const clearAskBtn = $('px-btn-clear-ask');
    if (clearAskBtn) clearAskBtn.disabled = state.pxBusy || !configured;

    const testBtn = $('px-btn-test');
    if (testBtn) testBtn.disabled = state.pxBusy || !running;

    // خلاصه سانسورشده کانفیگ
    const parsedCard = $('px-parsed-card');
    const parsedGrid = $('px-parsed-grid');
    const insecureNote = $('px-insecure-note');
    if (parsedCard && parsedGrid) {
      const p = ps.parsed_safe;
      if (configured && p) {
        const items = [
          ['پروتکل', p.protocol || '—', true],
          ['سرور و پورت', `${p.address || '—'}:${p.port || '—'}`, true],
          ['انتقال / امنیت', `${(p.network || '—').toUpperCase()} · ${(p.security || '—').toUpperCase()}`, true],
        ];
        if (p.kind === 'vless') {
          items.push(['SNI', p.sni || '—', true]);
          items.push(['Host / Path', `${p.host || '—'} (${p.path || '/'})`, true]);
          items.push(['UUID (ماسک‌شده)', p.uuid_masked || '****', true]);
          items.push(['Fingerprint', p.fingerprint || 'پیش‌فرض', true]);
          if (p.remark) items.push(['برچسب', p.remark, false]);
        } else {
          items.push(['احراز هویت', p.has_auth ? 'دارد (ماسک‌شده)' : 'ندارد', false]);
        }
        parsedGrid.innerHTML = items
          .map(([k, v, isLtr]) => (
            `<div class="proxy-meta-item"><span>${escapeHtml(k)}</span><strong${isLtr ? ' class="ltr-text"' : ''}>${escapeHtml(v)}</strong></div>`
          ))
          .join('');
        parsedCard.classList.remove('hidden');
        if (insecureNote) {
          insecureNote.classList.toggle('hidden', !Boolean(p.stripped_insecure_flag));
        }
      } else {
        parsedGrid.innerHTML = '';
        parsedCard.classList.add('hidden');
        if (insecureNote) insecureNote.classList.add('hidden');
      }
    }

    // وضعیت هسته Xray
    const xStatus = $('px-xray-status');
    const xVer = $('px-xray-version');
    const xEp = $('px-local-endpoint');
    const xBtn = $('px-btn-install-xray');
    if (xStatus) {
      xStatus.textContent = ps.xray_installing
        ? 'در حال نصب…'
        : ps.xray_available
          ? 'آماده (نصب‌شده)'
          : 'نصب نشده';
    }
    if (xVer) {
      xVer.textContent = ps.xray_version ? ps.xray_version : 'نسخه: نصب نشده (در اولین فعال‌سازی vless خودکار دریافت می‌شود)';
    }
    if (xEp) {
      xEp.textContent = ps.local_endpoint ? ps.local_endpoint : 'غیرفعال';
    }
    if (xBtn) {
      xBtn.disabled = state.pxBusy || Boolean(ps.xray_installing);
      xBtn.textContent = ps.xray_installing
        ? 'در حال دریافت و بررسی SHA-256…'
        : ps.xray_available
          ? 'بررسی مجدد Xray'
          : 'نصب خودکار Xray (با SHA-256)';
    }

    // آخرین نتیجه تست اتصال
    const testResBox = $('px-test-result');
    if (testResBox) {
      const lt = ps.last_test;
      if (lt) {
        testResBox.className = `report-box ${lt.ok ? 'success' : 'danger'}`;
        const codeTxt = lt.status_code ? ` · HTTP ${faDigits(lt.status_code)}` : '';
        const ctTxt = lt.content_type ? ` · ${lt.content_type}` : '';
        const msTxt = lt.elapsed_ms != null ? ` · ${faDigits(lt.elapsed_ms)}ms` : '';
        testResBox.textContent = `${lt.message} (${lt.url_safe || ''}${codeTxt}${ctTxt}${msTxt})`;
        testResBox.classList.remove('hidden');
      } else {
        testResBox.classList.add('hidden');
      }
    }

    // لاگ سانسورشده Xray
    const logBox = $('px-xray-log-box');
    if (logBox) {
      const lines = ps.recent_xray_logs || [];
      logBox.textContent = lines.length
        ? lines.join('\n')
        : 'هنوز لاگی از Xray ثبت نشده است.';
    }
  }

  function setProxyBusy(busy) {
    state.pxBusy = busy;
    ['px-toggle-switch', 'px-btn-save', 'px-btn-save-enable', 'px-btn-install-xray', 'px-btn-test'].forEach((id) => {
      const el = $(id);
      if (el) el.disabled = busy;
    });
  }

  function updateFolderPathPreviews() {
    const rawRoot = (state.storageRoot || '4-DGS(Data-Gathering-System)').replace(/\/+$/, '');
    const prettyRoot = rawRoot.includes('/MyDrive/')
      ? rawRoot.slice(rawRoot.indexOf('MyDrive/'))
      : rawRoot.endsWith('/MyDrive')
        ? 'MyDrive'
        : rawRoot;
    const rootName = prettyRoot.split('/').pop() || '4-DGS(Data-Gathering-System)';

    const cleanSub = (val, fallback) => {
      let s = String(val || '').trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
      const low = s.toLowerCase();
      for (const p of [`${rootName}/`, '4-DGS(Data-Gathering-System)/']) {
        if (low.startsWith(p.toLowerCase())) {
          s = s.slice(p.length).replace(/^\/+/, '');
          break;
        }
      }
      if (!s || s.toLowerCase() === rootName.toLowerCase()) return fallback;
      return s;
    };

    const tgEl = $('tg-folder-fullpath');
    const tgIn = $('tg-folder');
    if (tgEl && tgIn) {
      tgEl.textContent = `${prettyRoot}/${cleanSub(tgIn.value, 'Telegram_Archive')}`;
    }
    const lkEl = $('lk-folder-fullpath');
    const lkIn = $('lk-folder');
    if (lkEl && lkIn) {
      lkEl.textContent = `${prettyRoot}/${cleanSub(lkIn.value, 'Link_Archive')}`;
    }
  }

  function bindProxyEvents() {
    const uriInput = $('px-uri-input');
    const revealBtn = $('px-btn-reveal');
    if (revealBtn && uriInput) {
      revealBtn.addEventListener('click', () => {
        const show = uriInput.type === 'password';
        uriInput.type = show ? 'text' : 'password';
        revealBtn.textContent = show ? 'مخفی' : 'نمایش';
        revealBtn.setAttribute('aria-pressed', show ? 'true' : 'false');
      });
    }

    async function submitProxyConfig(enableNow) {
      const raw = (uriInput ? uriInput.value : '').trim();
      if (!raw) {
        setNotice('px-notice', 'ابتدا لینک کانفیگ (vless:// یا http/https/socks5) را وارد کنید.', 'warning');
        if (uriInput) uriInput.focus();
        return;
      }
      setProxyBusy(true);
      setNotice(
        'px-notice',
        enableNow
          ? 'در حال اعتبارسنجی کانفیگ و فعال‌سازی پروکسی (در صورت نیاز Xray با بررسی SHA-256 دریافت می‌شود)…'
          : 'در حال اعتبارسنجی و ذخیره کانفیگ در حافظه موقت…',
        'info',
      );
      try {
        const res = await apiFetch('/api/proxy/config', {
          method: 'POST',
          body: {
            uri: raw,
            apply_to_links: Boolean($('px-apply-links').checked),
            enable: Boolean(enableNow),
            auto_install_xray: true,
          },
        });
        // پاک‌کردن ورودی از DOM پس از ارسال تا UUID/رمز روی صفحه نماند
        if (uriInput) {
          uriInput.value = '';
          uriInput.type = 'password';
        }
        if (revealBtn) {
          revealBtn.textContent = 'نمایش';
          revealBtn.setAttribute('aria-pressed', 'false');
        }
        $('px-clear-confirm').classList.add('hidden');
        setNotice('px-notice', res.message, enableNow ? 'success' : 'info');
        renderProxyState(res.state);
      } catch (err) {
        setNotice('px-notice', `خطا: ${err.message}`, 'danger');
      } finally {
        setProxyBusy(false);
        if (state.pxState) renderProxyState(state.pxState);
        pollNow();
      }
    }

    $('px-btn-save').addEventListener('click', () => submitProxyConfig(false));
    $('px-btn-save-enable').addEventListener('click', () => submitProxyConfig(true));

    // کلید تاگل روشن/خاموش
    $('px-toggle-switch').addEventListener('click', async () => {
      const cur = state.pxState || {};
      const wantOn = !Boolean(cur.running);
      if (wantOn && !cur.configured) {
        const pasted = (uriInput ? uriInput.value : '').trim();
        if (pasted) {
          await submitProxyConfig(true);
          return;
        }
        setNotice('px-notice', 'ابتدا کانفیگ پروکسی را در کادر پایین وارد کنید و «ذخیره و فعال‌سازی» را بزنید.', 'warning');
        if (uriInput) uriInput.focus();
        return;
      }
      setProxyBusy(true);
      setNotice(
        'px-notice',
        wantOn ? 'در حال روشن‌کردن پروکسی…' : 'در حال خاموش‌کردن پروکسی و حذف فایل موقت…',
        'info',
      );
      try {
        const res = await apiFetch('/api/proxy/toggle', {
          method: 'POST',
          body: {
            enabled: wantOn,
            apply_to_links: Boolean($('px-apply-links').checked),
            auto_install_xray: true,
          },
        });
        setNotice('px-notice', res.message, wantOn ? 'success' : 'info');
        renderProxyState(res.state);
      } catch (err) {
        setNotice('px-notice', `خطا: ${err.message}`, 'danger');
      } finally {
        setProxyBusy(false);
        if (state.pxState) renderProxyState(state.pxState);
        pollNow();
      }
    });

    // تغییر چک‌باکس اعمال روی لینک‌ها
    $('px-apply-links').addEventListener('change', async () => {
      const cur = state.pxState || {};
      if (!cur.configured) return;
      setProxyBusy(true);
      try {
        const res = await apiFetch('/api/proxy/toggle', {
          method: 'POST',
          body: {
            enabled: Boolean(cur.running),
            apply_to_links: Boolean($('px-apply-links').checked),
            auto_install_xray: false,
          },
        });
        setNotice('px-notice', res.message, 'info');
        renderProxyState(res.state);
      } catch (err) {
        setNotice('px-notice', `خطا: ${err.message}`, 'danger');
      } finally {
        setProxyBusy(false);
        if (state.pxState) renderProxyState(state.pxState);
      }
    });

    // پاک‌کردن با تأیید درون‌خطی (بدون Modal!)
    $('px-btn-clear-ask').addEventListener('click', () => {
      $('px-clear-confirm').classList.remove('hidden');
    });
    $('px-btn-clear-no').addEventListener('click', () => {
      $('px-clear-confirm').classList.add('hidden');
    });
    $('px-btn-clear-yes').addEventListener('click', async () => {
      setProxyBusy(true);
      try {
        const res = await apiFetch('/api/proxy/clear', {
          method: 'POST',
          body: { confirmed: true },
        });
        $('px-clear-confirm').classList.add('hidden');
        if (uriInput) uriInput.value = '';
        setNotice('px-notice', res.message, 'warning');
        renderProxyState(res.state);
      } catch (err) {
        setNotice('px-notice', `خطا: ${err.message}`, 'danger');
      } finally {
        setProxyBusy(false);
        if (state.pxState) renderProxyState(state.pxState);
        pollNow();
      }
    });

    // بررسی / نصب خودکار هسته Xray
    $('px-btn-install-xray').addEventListener('click', async () => {
      setProxyBusy(true);
      setNotice('px-notice', 'در حال بررسی/دریافت هسته رسمی Xray-core از GitHub با تأیید SHA-256…', 'info');
      try {
        const res = await apiFetch('/api/proxy/install-xray', { method: 'POST' });
        setNotice('px-notice', res.message, 'success');
        renderProxyState(res.state);
      } catch (err) {
        setNotice('px-notice', `خطا: ${err.message}`, 'danger');
      } finally {
        setProxyBusy(false);
        if (state.pxState) renderProxyState(state.pxState);
        pollNow();
      }
    });

    // تست اتصال از طریق پروکسی
    $('px-btn-test').addEventListener('click', async () => {
      const targetUrl = ($('px-test-url').value || '').trim();
      setProxyBusy(true);
      setNotice('px-notice', 'در حال تست اتصال از طریق پروکسی فعال…', 'info');
      try {
        const res = await apiFetch('/api/proxy/test', {
          method: 'POST',
          body: { url: targetUrl, timeout: 20 },
        });
        setNotice('px-notice', res.message, res.ok ? 'success' : 'warning');
        renderProxyState(res.state);
      } catch (err) {
        setNotice('px-notice', `خطا: ${err.message}`, 'danger');
      } finally {
        setProxyBusy(false);
        if (state.pxState) renderProxyState(state.pxState);
      }
    });
  }

  // ---------- Polling زنده ----------

  async function pollNow() {
    if (state.pollInFlight) return;
    state.pollInFlight = true;
    try {
      const [tg, lk, px] = await Promise.all([
        apiFetch('/api/telegram/state'),
        apiFetch('/api/links/state'),
        apiFetch('/api/proxy/state'),
      ]);
      updateOverviewCards(tg, lk);
      renderProxyState(px);
      if (state.activeModule === 'telegram') renderTelegramState(tg);
      if (state.activeModule === 'links') renderLinksState(lk);
    } catch (e) {
      // خطای موقت شبکه نادیده گرفته می‌شود تا در تیک بعدی بازیابی شود
    } finally {
      state.pollInFlight = false;
    }
  }

  async function bootstrap() {
    initTheme();
    updateTehranClock();
    setInterval(updateTehranClock, 1000);

    renderExtensionChips('tg-ext-chips', state.tgSelectedExts);
    renderExtensionChips('lk-ext-chips', state.lkSelectedExts);
    initPresets();

    // رویدادهای ناوبری
    document.querySelectorAll('.module-btn').forEach((b) => {
      b.addEventListener('click', () => switchModule(b.dataset.module));
    });
    document.querySelectorAll('[data-go-module]').forEach((b) => {
      b.addEventListener('click', () => switchModule(b.dataset.goModule));
    });
    document.querySelectorAll('[data-tg-tab]').forEach((b) => {
      b.addEventListener('click', () => switchTgTab(b.dataset.tgTab));
    });
    document.querySelectorAll('[data-lk-tab]').forEach((b) => {
      b.addEventListener('click', () => switchLkTab(b.dataset.lkTab));
    });
    async function flushDiagnostics(targetNoticeId) {
      try {
        const res = await apiFetch('/api/diagnostics/flush', { method: 'POST' });
        if (targetNoticeId === 'ov-diag-notice') {
          $('ov-diag-notice').textContent =
            `${res.message} (${faDigits(res.issues_count)} خطای ثبت‌شده در ${faDigits(res.domain_count)} دامنه).`;
        } else {
          setNotice(targetNoticeId, res.message, 'success');
        }
        if (res.status && res.status.display_path) {
          $('ov-diag-path').textContent = res.status.display_path;
        }
      } catch (err) {
        if (targetNoticeId === 'ov-diag-notice') {
          $('ov-diag-notice').textContent = `خطا در ذخیره لاگ: ${err.message}`;
        } else {
          setNotice(targetNoticeId, `خطا در ذخیره لاگ: ${err.message}`, 'danger');
        }
      }
    }

    $('btn-refresh-archives').addEventListener('click', refreshArchives);
    $('btn-diag-flush').addEventListener('click', () => flushDiagnostics('ov-diag-notice'));
    $('lk-btn-diag-flush').addEventListener('click', () => flushDiagnostics('lk-notice'));

    bindTelegramEvents();
    bindLinksEvents();
    bindProxyEvents();
    $('tg-folder').addEventListener('input', updateFolderPathPreviews);
    $('lk-folder').addEventListener('input', updateFolderPathPreviews);

    // بارگذاری اولیه اطلاعات کلی
    try {
      const ov = await apiFetch('/api/overview');
      const badge = $('storage-badge');
      badge.textContent = ov.drive_mounted ? `☁ ${ov.storage_label}` : `💾 ${ov.storage_label}`;
      badge.classList.toggle('drive-on', Boolean(ov.drive_mounted));
      badge.title = ov.storage_root || '';
      state.storageRoot = ov.storage_root || '';
      $('ov-storage-root').textContent = ov.storage_root || '—';
      if (ov.diagnostics && ov.diagnostics.display_path) {
        $('ov-diag-path').textContent = ov.diagnostics.display_path;
      }

      if (ov.telegram && ov.telegram.folder_name) $('tg-folder').value = ov.telegram.folder_name;
      if (ov.links && ov.links.folder_name) $('lk-folder').value = ov.links.folder_name;
      updateFolderPathPreviews();

      renderArchivesTable(ov.archives || []);
      updateOverviewCards(ov.telegram, ov.links);
      renderProxyState(ov.proxy);
      renderTelegramState(ov.telegram);
      renderLinksState(ov.links);
    } catch (e) {}

    // بازیابی تب/ماژول قبلی در همان Session
    try {
      const savedMod = sessionStorage.getItem('dgs-module');
      const savedTgTab = sessionStorage.getItem('dgs-tg-tab');
      const savedLkTab = sessionStorage.getItem('dgs-lk-tab');
      if (savedTgTab) switchTgTab(savedTgTab);
      if (savedLkTab) switchLkTab(savedLkTab);
      if (savedMod && ['overview', 'telegram', 'links', 'proxy'].includes(savedMod)) {
        switchModule(savedMod);
      }
    } catch (e) {}

    setInterval(pollNow, 1200);
  }

  document.addEventListener('DOMContentLoaded', bootstrap);
})();
