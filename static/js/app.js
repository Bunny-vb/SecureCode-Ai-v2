// Client-side interactivity for AI-Powered Secure Code Review Assistant

function syncThemeButton() {
  const current = document.documentElement.getAttribute('data-bs-theme') || 'dark';
  const icon = document.getElementById('themeToggleIcon');
  const label = document.getElementById('themeToggleLabel');
  if (!icon || !label) return;
  if (current === 'dark') {
    icon.className = 'bi bi-sun-fill me-1 text-accent-amber';
    label.textContent = 'Light';
  } else {
    icon.className = 'bi bi-moon-stars-fill me-1';
    label.textContent = 'Dark';
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-bs-theme') || 'dark';
  const next = current === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-bs-theme', next);
  localStorage.setItem('scr_label_theme', next);
  syncThemeButton();
  window.dispatchEvent(new CustomEvent('scr:themechange', { detail: { theme: next } }));
}

function formatUtcDatesToLocalAmPm() {
  document.querySelectorAll('.js-local-dt').forEach((el) => {
    const raw = (el.textContent || '').trim();
    const m = raw.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\s*UTC$/);
    if (!m) return;
    const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
    if (Number.isNaN(d.getTime())) return;
    const datePart = d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
    const timePart = d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: true });
    el.textContent = `${datePart}, ${timePart}`;
  });
}

document.addEventListener('DOMContentLoaded', () => {
  syncThemeButton();
  formatUtcDatesToLocalAmPm();
});

function togglePasswordVisibility(inputId, btn) {
  const input = document.getElementById(inputId);
  if (!input) return;
  const isHidden = input.type === 'password';
  input.type = isHidden ? 'text' : 'password';
  const icon = btn?.querySelector('i');
  if (icon) {
    icon.className = isHidden ? 'bi bi-eye-slash-fill' : 'bi bi-eye-fill';
  }
  if (btn) {
    btn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
    btn.setAttribute('title', isHidden ? 'Hide password' : 'Show password');
  }
}

function toggleBeginnerMode() {
  const checked = Boolean(document.getElementById('beginnerToggle')?.checked);
  const wrapper = document.getElementById('beginnerToggleWrapper');
  if (wrapper) {
    wrapper.classList.toggle('is-active', checked);
  }
  document.querySelectorAll('.beginner-section').forEach((el) => {
    el.classList.toggle('d-none', !checked);
  });
  document.querySelectorAll('.technical-section').forEach((el) => {
    el.classList.toggle('d-none', checked);
  });
}

const _editedFixedByFile = {};
let _currentCompareFileIdx = null;

function _getCurrentCompareFileIdx() {
  if (_currentCompareFileIdx !== null) return _currentCompareFileIdx;
  const cmpSel = document.getElementById('compareFileSelect');
  _currentCompareFileIdx = cmpSel ? String(cmpSel.value) : '0';
  return _currentCompareFileIdx;
}

function selectProjectFile(fileIdx, syncFilter = false) {
  const panes = document.querySelectorAll('.project-file-pane');
  if (!panes.length) return;
  const targetStr = String(fileIdx);
  panes.forEach((pane) => {
    pane.classList.toggle('d-none', pane.getAttribute('data-file-index') !== targetStr);
  });
  const sel = document.getElementById('projectFileSelect');
  if (sel && sel.value !== targetStr) {
    sel.value = targetStr;
  }
  if (syncFilter) {
    const filterSel = document.getElementById('vulnFileFilterSelect');
    if (filterSel && [...filterSel.options].some((o) => o.value === targetStr)) {
      filterSel.value = targetStr;
      filterFindingsByFile(targetStr, false);
    }
    selectCompareFile(targetStr, false);
  }
}

function filterFindingsByFile(fileIdx, syncSource = true) {
  const targetStr = String(fileIdx);
  let visibleCount = 0;
  document.querySelectorAll('.vuln-card[data-file-index]').forEach((card) => {
    const cardFile = card.getAttribute('data-file-index');
    const show = targetStr === 'all' || cardFile === targetStr;
    card.classList.toggle('d-none', !show);
    if (show) visibleCount += 1;
  });
  const emptyAlert = document.getElementById('noFileFindingsAlert');
  if (emptyAlert) {
    emptyAlert.classList.toggle('d-none', visibleCount > 0);
  }
  if (syncSource && targetStr !== 'all') {
    selectProjectFile(targetStr, false);
    selectCompareFile(targetStr, false);
  }
}

function selectCompareFile(fileIdx, syncOthers = false) {
  const comparePanes = document.querySelectorAll('.compare-file-pane');
  if (!comparePanes.length) return;
  const targetStr = String(fileIdx);
  const editor = document.getElementById('fixedCodeEditor');
  if (editor) {
    _editedFixedByFile[_getCurrentCompareFileIdx()] = editor.value;
  }

  comparePanes.forEach((pane) => {
    pane.classList.toggle('d-none', pane.getAttribute('data-file-index') !== targetStr);
  });

  const cmpSel = document.getElementById('compareFileSelect');
  let selectedLang = '';
  if (cmpSel) {
    if ([...cmpSel.options].some((o) => o.value === targetStr)) {
      cmpSel.value = targetStr;
    }
    const opt = cmpSel.options[cmpSel.selectedIndex];
    selectedLang = opt ? (opt.getAttribute('data-lang') || '') : '';
  }

  if (editor) {
    if (Object.prototype.hasOwnProperty.call(_editedFixedByFile, targetStr)) {
      editor.value = _editedFixedByFile[targetStr];
    } else {
      const fixedData = document.querySelector(`.compare-fixed-data[data-file-index="${targetStr}"]`);
      if (fixedData) editor.value = fixedData.value;
    }
  }

  const diffData = document.querySelector(`.compare-diff-data[data-file-index="${targetStr}"]`);
  const diffRaw = document.getElementById('diffViewerRaw');
  const diffViewer = document.getElementById('diffViewer');
  if (diffData && diffRaw && diffViewer) {
    const rawText = diffData.textContent || '';
    diffRaw.textContent = rawText;
    diffViewer.dataset.lang = selectedLang || diffViewer.dataset.lang || '';
    renderDiffViewer(diffViewer, rawText, diffViewer.dataset.lang);
  }

  const verifyBox = document.getElementById('verifyResultBox');
  if (verifyBox) {
    verifyBox.className = 'd-none';
    verifyBox.innerHTML = '';
  }

  _currentCompareFileIdx = targetStr;

  if (syncOthers && targetStr !== 'all') {
    selectProjectFile(targetStr, false);
    const filterSel = document.getElementById('vulnFileFilterSelect');
    if (filterSel && [...filterSel.options].some((o) => o.value === targetStr)) {
      filterSel.value = targetStr;
      filterFindingsByFile(targetStr, false);
    }
  }
}

function jumpToLine(lineNo, prefix = 'src-line-') {
  const target = document.getElementById(prefix + lineNo);
  if (target) {
    const pane = target.closest('.project-file-pane');
    if (pane && pane.classList.contains('d-none')) {
      selectProjectFile(pane.getAttribute('data-file-index'), false);
    }
    target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    target.classList.add('is-focused');
    setTimeout(() => target.classList.remove('is-focused'), 1800);
  }
}

function jumpToFindingCard(cardIdx) {
  const card = document.getElementById('vuln-card-' + cardIdx);
  if (card) {
    if (card.classList.contains('d-none')) {
      const filterSel = document.getElementById('vulnFileFilterSelect');
      if (filterSel) filterSel.value = 'all';
      filterFindingsByFile('all');
    }
    card.scrollIntoView({ behavior: 'smooth', block: 'center' });
    card.classList.add('is-focused');
    setTimeout(() => card.classList.remove('is-focused'), 1800);
  }
}

function flashCopyButton(btn, label = 'Copied') {
  if (!btn) return;
  const orig = btn.innerHTML;
  btn.innerHTML = `<i class="bi bi-check2 me-1"></i>${label}`;
  setTimeout(() => {
    btn.innerHTML = orig;
  }, 1500);
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    flashCopyButton(btn);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    flashCopyButton(btn);
  }
}

function copyCodeElement(elementId, btn) {
  const el = document.getElementById(elementId);
  if (!el) return;
  const text = el.tagName === 'TEXTAREA' ? el.value : (el.textContent || '');
  copyText(text, btn);
}

function copySourceViewer(viewerId, btn) {
  const viewer = document.getElementById(viewerId);
  if (!viewer) return;
  const activePane = viewer.querySelector('.project-file-pane:not(.d-none)');
  const scope = activePane || viewer;
  const lines = [...scope.querySelectorAll('.code-line-text')].map((node) => node.textContent || '');
  copyText(lines.join('\n'), btn);
}

const SYNTAX_KEYWORDS = new Set([
  'and', 'as', 'assert', 'async', 'await', 'break', 'case', 'catch', 'class', 'const',
  'continue', 'default', 'def', 'del', 'delete', 'do', 'elif', 'else', 'enum', 'except',
  'export', 'extends', 'finally', 'fn', 'for', 'from', 'func', 'function', 'global', 'if',
  'implements', 'import', 'in', 'include', 'instanceof', 'interface', 'is', 'lambda', 'let',
  'match', 'mut', 'new', 'nonlocal', 'not', 'or', 'package', 'pass', 'private', 'protected',
  'public', 'raise', 'return', 'static', 'struct', 'switch', 'throw', 'throws', 'try',
  'typeof', 'use', 'using', 'var', 'void', 'while', 'with', 'yield',
  'SELECT', 'select', 'FROM', 'from', 'WHERE', 'where', 'INSERT', 'insert', 'INTO', 'into',
  'VALUES', 'values', 'UPDATE', 'update', 'SET', 'set', 'DELETE', 'delete', 'JOIN', 'join',
  'ORDER', 'order', 'BY', 'by', 'GROUP', 'group', 'LIMIT', 'limit', 'CREATE', 'create',
  'TABLE', 'table', 'DROP', 'drop', 'AND', 'OR', 'NOT', 'AS', 'ON', 'LIKE',
]);

const SYNTAX_CONSTANTS = new Set([
  'True', 'False', 'None', 'true', 'false', 'null', 'undefined', 'nil',
  'NaN', 'Infinity', 'self', 'this', 'super', '__name__',
]);

const SYNTAX_TYPES = new Set([
  'str', 'int', 'float', 'bool', 'list', 'dict', 'tuple', 'set', 'bytes', 'bytearray',
  'char', 'double', 'long', 'short', 'unsigned', 'signed', 'size_t', 'String', 'Integer',
  'Boolean', 'Array', 'Object', 'Map', 'Set', 'Promise', 'Exception', 'Error', 'ValueError',
  'RuntimeError', 'os', 'sys', 're', 'json', 'sqlite3', 'subprocess', 'hashlib', 'pickle',
  'yaml', 'requests', 'Flask', 'FastAPI', 'request', 'cursor', 'conn', 'document', 'window',
  'console', 'process', 'fetch', 'mysqli', 'PDO', 'printf', 'sprintf', 'strcpy', 'gets',
  'eval', 'exec', 'system', 'popen', 'innerHTML', 'textContent',
]);

function buildSyntaxTokenRegex(lang) {
  const l = (lang || '').toLowerCase();
  const isCStyle = [
    'c', 'c++', 'cpp', 'java', 'javascript', 'typescript', 'c#', 'csharp',
    'go', 'rust', 'kotlin', 'swift', 'php',
  ].includes(l);
  const parts = [];

  if (l === 'html') {
    parts.push('<!--([\\s\\S]*?)-->');
  }
  if (!isCStyle && l !== 'sql') {
    parts.push('#[^\\n]*');
  } else if (l === 'c' || l === 'c++' || l === 'cpp') {
    parts.push('^\\s*#(?:include|define|ifdef|ifndef|endif|pragma|if|else)\\b[^\\n]*');
  }
  if (isCStyle || l === 'auto-detect' || !l) {
    parts.push('\\/\\/[^\\n]*');
    parts.push('\\/\\*[\\s\\S]*?\\*\\/');
  }
  if (l === 'sql') {
    parts.push('--[^\\n]*');
  }

  parts.push('"""[\\s\\S]*?"""');
  parts.push("'''[\\s\\S]*?'''");
  parts.push('"(?:\\\\.|[^"\\\\\\n])*"');
  parts.push("'(?:\\\\.|[^'\\\\\\n])*'");
  parts.push('`(?:\\\\.|[^`\\\\])*`');
  parts.push('@[A-Za-z_][A-Za-z0-9_.]*');
  if (l === 'html') {
    parts.push('<\\/?[A-Za-z][A-Za-z0-9-]*');
  }
  parts.push('\\b(?:0[xXbBoO][0-9a-fA-F_]+|\\d+(?:\\.\\d+)?)\\b');
  parts.push('\\b[A-Za-z_$][A-Za-z0-9_$]*\\b');
  parts.push('[=+\\-*/%<>!&|^~?:]+');

  return new RegExp(parts.join('|'), 'gm');
}

function buildHighlightedFragment(text, lang) {
  const frag = document.createDocumentFragment();
  if (!text) return frag;

  const l = (lang || '').toLowerCase();
  const regex = buildSyntaxTokenRegex(lang);
  let lastIndex = 0;
  let match;

  while ((match = regex.exec(text)) !== null) {
    if (match.index > lastIndex) {
      frag.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
    }
    const tok = match[0];
    let cls = '';

    if (
      tok.startsWith('<!--') ||
      tok.startsWith('//') ||
      tok.startsWith('/*') ||
      (tok.startsWith('--') && l === 'sql') ||
      (tok.startsWith('#') && !/^\s*#(?:include|define|ifdef|ifndef|endif|pragma|if|else)\b/.test(tok))
    ) {
      cls = 'tok-com';
    } else if (/^\s*#(?:include|define|ifdef|ifndef|endif|pragma|if|else)\b/.test(tok) || tok.startsWith('@')) {
      cls = 'tok-dec';
    } else if (tok.startsWith('<') && l === 'html') {
      cls = 'tok-kw';
    } else if (tok.startsWith('"') || tok.startsWith("'") || tok.startsWith('`')) {
      cls = 'tok-str';
    } else if (/^(?:0[xXbBoO][0-9a-fA-F_]+|\d)/.test(tok)) {
      cls = 'tok-num';
    } else if (/^[A-Za-z_$]/.test(tok)) {
      if (SYNTAX_KEYWORDS.has(tok)) {
        cls = 'tok-kw';
      } else if (SYNTAX_CONSTANTS.has(tok)) {
        cls = 'tok-num';
      } else if (SYNTAX_TYPES.has(tok)) {
        cls = 'tok-type';
      } else {
        const tail = text.slice(regex.lastIndex);
        if (/^\s*\(/.test(tail)) {
          cls = 'tok-fn';
        }
      }
    } else {
      cls = 'tok-op';
    }

    if (cls) {
      const span = document.createElement('span');
      span.className = cls;
      span.textContent = tok;
      frag.appendChild(span);
    } else {
      frag.appendChild(document.createTextNode(tok));
    }

    lastIndex = regex.lastIndex;
    if (regex.lastIndex === match.index) {
      regex.lastIndex += 1;
    }
  }

  if (lastIndex < text.length) {
    frag.appendChild(document.createTextNode(text.slice(lastIndex)));
  }
  return frag;
}

function initCodeHighlighting() {
  document.querySelectorAll('.code-viewer').forEach((viewer) => {
    const lang = viewer.dataset.lang || '';
    viewer.querySelectorAll('.code-line-text').forEach((lineEl) => {
      const raw = lineEl.textContent || '';
      lineEl.textContent = '';
      lineEl.appendChild(buildHighlightedFragment(raw, lang));
    });
  });

  document.querySelectorAll('.js-code-highlight').forEach((block) => {
    const lang = block.dataset.lang || '';
    const raw = block.textContent || '';
    block.textContent = '';
    block.appendChild(buildHighlightedFragment(raw, lang));
  });

function renderDiffViewer(diffEl, raw, lang) {
  diffEl.textContent = '';
  const lines = (raw || '').split(/\r?\n/);

  if (lines.length === 1 && lines[0].trim() === 'No line changes suggested.') {
    const empty = document.createElement('div');
    empty.className = 'diff-line diff-meta px-3';
    empty.textContent = lines[0];
    diffEl.appendChild(empty);
    return;
  }

  lines.forEach((line) => {
    const row = document.createElement('div');
    const signSpan = document.createElement('span');
    signSpan.className = 'diff-sign';
    const contentSpan = document.createElement('span');
    contentSpan.className = 'diff-code';

    if (line.startsWith('---') || line.startsWith('+++')) {
      row.className = 'diff-line diff-meta';
      signSpan.textContent = ' ';
      contentSpan.textContent = line;
    } else if (line.startsWith('@@')) {
      row.className = 'diff-line diff-hunk';
      signSpan.textContent = '@';
      contentSpan.textContent = line;
    } else if (line.startsWith('-')) {
      row.className = 'diff-line diff-del';
      signSpan.textContent = '-';
      contentSpan.appendChild(buildHighlightedFragment(line.slice(1), lang));
    } else if (line.startsWith('+')) {
      row.className = 'diff-line diff-add';
      signSpan.textContent = '+';
      contentSpan.appendChild(buildHighlightedFragment(line.slice(1), lang));
    } else {
      row.className = 'diff-line diff-ctx';
      signSpan.textContent = ' ';
      const codePart = line.startsWith(' ') ? line.slice(1) : line;
      contentSpan.appendChild(buildHighlightedFragment(codePart, lang));
    }

    row.appendChild(signSpan);
    row.appendChild(contentSpan);
    diffEl.appendChild(row);
  });
}
window.renderDiffViewer = renderDiffViewer;

  document.querySelectorAll('.js-diff-highlight').forEach((diffEl) => {
    const lang = diffEl.dataset.lang || '';
    const raw = diffEl.textContent || '';
    renderDiffViewer(diffEl, raw, lang);
  });

  document.querySelectorAll('.code-line-vuln[data-card-target]').forEach((lineEl) => {
    lineEl.addEventListener('click', () => {
      const cardIdx = lineEl.dataset.cardTarget;
      if (cardIdx) jumpToFindingCard(cardIdx);
    });
  });
}

document.addEventListener('DOMContentLoaded', () => {
  initCodeHighlighting();
});

async function verifyFix(reviewId, csrfToken) {
  const btn = document.getElementById('verifyFixBtn');
  const box = document.getElementById('verifyResultBox');
  const editor = document.getElementById('fixedCodeEditor');
  if (!editor || !box) return;

  btn.disabled = true;
  btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Rescanning...';

  try {
    const cmpSel = document.getElementById('compareFileSelect');
    const selectedOpt = cmpSel ? cmpSel.options[cmpSel.selectedIndex] : null;
    const filePath = selectedOpt ? (selectedOpt.getAttribute('data-file-path') || '') : '';
    const resp = await fetch(`/reviews/${reviewId}/verify-fix`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        csrf_token: csrfToken,
        candidate_code: editor.value,
        file_path: filePath,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      box.className = 'alert alert-danger mt-3';
      box.textContent = data.error || 'Verification failed.';
      return;
    }

    const passed = data.verified;
    box.className = `alert ${passed ? 'alert-success' : 'alert-warning'} mt-3`;
    box.innerHTML = `
      <div class="fw-bold mb-1">
        ${passed ? '<i class="bi bi-shield-check me-1"></i>Fix Verified!' : '<i class="bi bi-exclamation-triangle me-1"></i>Partial Fix Detected'}
      </div>
      <div class="small">
        Vulnerabilities: <strong>${data.original_count}</strong> &rarr; <strong>${data.remaining_count}</strong>
        (${data.resolved_count} resolved) &bull;
        Security Score: <strong>${data.original_score}/100</strong> &rarr; <strong>${data.new_score}/100 (${data.new_code_quality})</strong>
      </div>
    `;
  } catch (err) {
    box.className = 'alert alert-danger mt-3';
    box.textContent = 'Network error during fix verification.';
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<i class="bi bi-shield-check me-1"></i>Verify Fix (Rescan)';
  }
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

function formatSimpleMarkdown(text) {
  let safe = escapeHtml(text);
  safe = safe.replace(/```[\s\S]*?```/g, (m) => {
    const inner = m.replace(/^```[^\n]*\n?/, '').replace(/```$/, '');
    return `<pre class="code-block my-2">${inner}</pre>`;
  });
  safe = safe.replace(/`([^`]+)`/g, '<code class="text-info">$1</code>');
  safe = safe.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  safe = safe.replace(/\n/g, '<br>');
  return safe;
}

async function sendChatQuestion(event, reviewId, csrfToken) {
  event.preventDefault();
  const input = document.getElementById('chatInput');
  const container = document.getElementById('chatMessages');
  const sendBtn = document.getElementById('chatSendBtn');
  const question = input.value.trim();
  if (!question) return;

  const userDiv = document.createElement('div');
  userDiv.className = 'chat-bubble-user mb-2 small';
  userDiv.textContent = question;
  container.appendChild(userDiv);
  input.value = '';
  container.scrollTop = container.scrollHeight;

  sendBtn.disabled = true;

  const chatProv = document.getElementById('chatAiProvider')?.value || 'local';
  const chatKey = document.getElementById('chatApiKey')?.value || '';
  const chatModel = document.getElementById('chatAiModel')?.value || '';
  const chatConsent = document.getElementById('chatConsent')?.checked ?? false;

  try {
    const resp = await fetch(`/reviews/${reviewId}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        csrf_token: csrfToken,
        question: question,
        ai_provider: chatProv,
        api_key: chatKey,
        ai_model: chatModel,
        external_consent: chatConsent,
      }),
    });
    const data = await resp.json();
    const botDiv = document.createElement('div');
    botDiv.className = 'chat-bubble-assistant mb-2 small';
    botDiv.innerHTML = formatSimpleMarkdown(data.reply || data.error || 'No response.');
    container.appendChild(botDiv);
    container.scrollTop = container.scrollHeight;
  } catch (err) {
    const errDiv = document.createElement('div');
    errDiv.className = 'chat-bubble-assistant text-danger mb-2 small';
    errDiv.textContent = 'Failed to reach AI Security Assistant.';
    container.appendChild(errDiv);
  } finally {
    sendBtn.disabled = false;
  }
}

function askSuggestedPrompt(text) {
  const input = document.getElementById('chatInput');
  if (input) {
    input.value = text;
    input.focus();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const chatProv = document.getElementById('chatAiProvider');
  const chatKey = document.getElementById('chatApiKey');
  const chatModel = document.getElementById('chatAiModel');

  if (chatProv && chatKey && chatModel) {
    const sp = sessionStorage.getItem('scr_ai_provider');
    const sk = sessionStorage.getItem('scr_ai_key');
    let sm = sessionStorage.getItem('scr_ai_model');
    if (sm === 'gemini-3.8-flash' || sm === 'gemini-2.5-flash') {
      sm = 'gemini-3.5-flash-lite';
      sessionStorage.setItem('scr_ai_model', sm);
    }
    if (sp && [...chatProv.options].some(o => o.value === sp)) chatProv.value = sp;
    if (sk) chatKey.value = sk;
    if (sm) chatModel.value = sm;

    chatProv.addEventListener('change', () => sessionStorage.setItem('scr_ai_provider', chatProv.value));
    chatKey.addEventListener('input', () => sessionStorage.setItem('scr_ai_key', chatKey.value));
    chatModel.addEventListener('input', () => sessionStorage.setItem('scr_ai_model', chatModel.value));
  }
});
