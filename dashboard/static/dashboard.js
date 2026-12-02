"use strict";

const byId = (id) => document.getElementById(id);
const form = byId("scan-form");
const input = byId("url");
const submit = byId("submit");
const errorBox = byId("scan-error");
const results = byId("results");
const modeControl = byId("scan-mode");
const methodsGrid = results.querySelector(".methods");
const hero = document.querySelector(".hero");
const highlight = byId("highlighted-url");
const featureList = byId("feature-list");
const activeFeature = byId("active-feature");
const verdict = byId("verdict");
const verdictLabel = byId("verdict-label");
const votesLabel = byId("verdict-votes");
const scanView = byId("scan-view");
const historyView = byId("history-view");
const scanTab = byId("show-scan");
const historyTab = byId("show-history");
const selectors = {
  rules: byId("version-rules"),
  lr: byId("version-lr"),
  rf: byId("version-rf"),
};
const kinds = Object.keys(selectors);
const modeLabels = { vote: "voteMode", rf_rules: "rfMode", lr_rules: "lrMode" };
const hybridKinds = { rf_rules: ["rules", "rf"], lr_rules: ["rules", "lr"] };
const methodCards = Object.fromEntries(
  kinds.map((kind) => [kind, document.querySelector(`[data-method="${kind}"]`)]),
);

const messages = {
  "zh-CN": {
    title: "钓鱼链接检测",
    home: "URLGuard 首页",
    navigation: "主导航",
    scanTab: "链接检测",
    history: "查询记录",
    local: "本地检测",
    languageLabel: "Switch to English",
    languageText: "EN",
    inputLabel: "待检测 URL",
    inputPlaceholder: "输入或粘贴 URL",
    start: "开始检测",
    scanning: "检测中",
    examples: "试用示例",
    normalExample: "正常链接",
    suspiciousExample: "可疑链接",
    modeLabel: "检测模式",
    voteMode: "三方法投票",
    rfMode: "随机森林 + 人工规则",
    lrMode: "逻辑回归 + 人工规则",
    results: "检测结果",
    waiting: "等待检测",
    suspicious: "疑似钓鱼",
    notFlagged: "未判为钓鱼",
    alert: "自动报警",
    review: "存疑待复核",
    low_risk: "低风险",
    votes: (count) => `${count} / 3 判为钓鱼`,
    rules: "人工规则",
    lr: "逻辑回归",
    rf: "随机森林",
    rulesVersion: "人工规则版本",
    lrVersion: "逻辑回归版本",
    rfVersion: "随机森林版本",
    ruleScore: "规则分数",
    probability: "模型分数",
    threshold: "阈值",
    highThreshold: "高阈值",
    flagged: "判为钓鱼",
    belowThreshold: "低于阈值",
    featuresTitle: "URL 特征拆解",
    featureCount: "16 项",
    ruleMatch: "规则命中",
    suspiciousClue: "可疑线索",
    emptyFeatures: "完成检测后显示 URL 片段与特征值",
    scannedUrl: "检测网址",
    chooseFeature: "选择特征以定位 URL 片段",
    noMatchingCharacters: "无对应字符",
    yes: "是",
    no: "否",
    back: "返回检测",
    emptyHistory: "暂无查询记录",
    historyCount: (count) => `${count} 条本地记录`,
    verdict: "综合判定",
    scanTime: "检测时间",
    errors: {
      url_required: "请输入要检测的网址。",
      url_too_long: (limit) => `网址长度请控制在 ${limit} 个字符以内。`,
      url_characters: "网址包含无效字符。",
      url_format: "网址格式无效，请检查主机名和端口。",
      url_scheme: "请输入有效的 HTTP 或 HTTPS 网址。",
      invalid_request: "请提交有效的检测请求。",
      invalid_versions: "请选择每种检测方法的有效版本。",
      invalid_mode: "请选择有效的检测模式。",
      scan_failed: "检测失败，请重试。",
      service_unavailable: "检测服务暂不可用，请重试。",
    },
    features: {
      url_length: "URL 长度",
      domain_length: "主机名长度",
      path_length: "路径长度",
      subdomain_count: "子域层数",
      host_is_ip: "IP 地址主机",
      at_symbol_count: "@ 符号数",
      hyphen_count: "连字符数",
      double_slash_after_scheme: "额外双斜杠",
      suspicious_keyword_hits: "可疑关键词数",
      brand_mismatch: "品牌域名不匹配",
      digit_ratio: "数字占比",
      has_suspicious_tld: "可疑域名后缀",
      is_url_shortener: "短链服务",
      is_free_hosting: "免费托管",
      uses_https: "使用 HTTPS",
      https_in_hostname_anomaly: "主机名含 https",
    },
  },
  en: {
    title: "Phishing URL Scanner",
    home: "URLGuard home",
    navigation: "Main navigation",
    scanTab: "Scan",
    history: "History",
    local: "Local scan",
    languageLabel: "切换到中文",
    languageText: "中文",
    inputLabel: "URL to scan",
    inputPlaceholder: "Enter or paste a URL",
    start: "Scan URL",
    scanning: "Scanning",
    examples: "Try an example",
    normalExample: "Normal URL",
    suspiciousExample: "Suspicious URL",
    modeLabel: "Detection mode",
    voteMode: "Three-method vote",
    rfMode: "Random forest + manual rules",
    lrMode: "Logistic regression + manual rules",
    results: "Scan Results",
    waiting: "Awaiting scan",
    suspicious: "Suspected phishing",
    notFlagged: "Not flagged",
    alert: "Automatic alert",
    review: "Needs review",
    low_risk: "Low risk",
    votes: (count) => `${count} / 3 flagged`,
    rules: "Manual Rules",
    lr: "Logistic Regression",
    rf: "Random Forest",
    rulesVersion: "Manual rules version",
    lrVersion: "Logistic regression version",
    rfVersion: "Random forest version",
    ruleScore: "Rule score",
    probability: "Model score",
    threshold: "Threshold",
    highThreshold: "High threshold",
    flagged: "Flagged",
    belowThreshold: "Below threshold",
    featuresTitle: "URL Features",
    featureCount: "16",
    ruleMatch: "Rule match",
    suspiciousClue: "Suspicious clue",
    emptyFeatures: "Scan a URL to see its highlights and feature values.",
    scannedUrl: "Scanned URL",
    chooseFeature: "Select a feature to locate it in the URL",
    noMatchingCharacters: "No matching characters",
    yes: "Yes",
    no: "No",
    back: "Back to scan",
    emptyHistory: "No scans yet",
    historyCount: (count) => `${count} saved ${count === 1 ? "scan" : "scans"}`,
    verdict: "Overall verdict",
    scanTime: "Scan time",
    errors: {
      url_required: "Enter a URL to scan.",
      url_too_long: (limit) => `Use a URL with no more than ${limit} characters.`,
      url_characters: "The URL contains invalid characters.",
      url_format: "Check the hostname and port in the URL.",
      url_scheme: "Enter a valid HTTP or HTTPS URL.",
      invalid_request: "Submit a valid scan request.",
      invalid_versions: "Select a valid version for each detection method.",
      invalid_mode: "Select a valid detection mode.",
      scan_failed: "The scan failed. Try again.",
      service_unavailable: "The scan service is temporarily unavailable. Try again.",
    },
    features: {
      url_length: "URL length",
      domain_length: "Hostname length",
      path_length: "Path length",
      subdomain_count: "Subdomain count",
      host_is_ip: "IP address as host",
      at_symbol_count: "@ count",
      hyphen_count: "Hyphen count",
      double_slash_after_scheme: "Extra double slash",
      suspicious_keyword_hits: "Suspicious keywords",
      brand_mismatch: "Brand mismatch",
      digit_ratio: "Digit ratio",
      has_suspicious_tld: "Suspicious TLD",
      is_url_shortener: "URL shortener",
      is_free_hosting: "Free hosting",
      uses_https: "Uses HTTPS",
      https_in_hostname_anomaly: "“https” in hostname",
    },
  },
};

const examples = {
  normal: "https://example.org/",
  suspicious: "http://paypal.com@https-verify-account.example.test/login//confirm?ref=20261201",
};
const historyKey = "urlguard.dashboard.history.v1";
const languageKey = "urlguard.dashboard.language";
const maxHistory = 50;
let language = "zh-CN";
try {
  if (localStorage.getItem(languageKey) === "en") language = "en";
} catch {
  // Keep the default language when browser storage is unavailable.
}
let savedHistory = readHistory();
let latest = null;
let pending = null;
let selectedFeature = null;
let activeError = null;

function setLanguage(next) {
  language = next;
  const copy = messages[language];
  document.documentElement.lang = language;
  document.title = `URLGuard · ${copy.title}`;

  for (const element of document.querySelectorAll("[data-copy]")) {
    element.textContent = copy[element.dataset.copy];
  }
  for (const element of document.querySelectorAll("[data-copy-label]")) {
    element.setAttribute("aria-label", copy[element.dataset.copyLabel]);
  }
  input.placeholder = copy[input.dataset.copyPlaceholder];

  const toggle = byId("language");
  const targetLanguage = language === "en" ? "zh-CN" : "en";
  toggle.lang = targetLanguage;
  toggle.setAttribute("aria-label", copy.languageLabel);
  toggle.firstElementChild.lang = targetLanguage;
  toggle.firstElementChild.textContent = copy.languageText;

  renderSubmitLabel();
  renderError();
  renderResults(latest, true, false);
  if (!historyView.hidden) renderHistory();
}

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function percent(number) {
  return `${(number * 100).toFixed(2)}%`;
}

function classification(result) {
  const copy = messages[language];
  if (result.decision) return copy[result.decision];
  return result.phishing ? copy.suspicious : copy.notFlagged;
}

function verdictTone(result) {
  if (!result) return "neutral";
  if (result.decision === "review") return "clue";
  return result.phishing ? "rule" : "low";
}

function scanMode(scan) {
  return scan.mode ?? "vote";
}

function activeKinds(mode) {
  return Object.hasOwn(hybridKinds, mode) ? hybridKinds[mode] : kinds;
}

function featureValue(key, value) {
  if (typeof value === "boolean") return value ? messages[language].yes : messages[language].no;
  if (key === "digit_ratio") return percent(value);
  return String(value);
}

function chosenVersions() {
  return Object.fromEntries(kinds.map((kind) => [kind, selectors[kind].value]));
}

function matchesChoice(scan, mode, versions) {
  return scanMode(scan) === mode && (mode !== "vote" ||
    kinds.every((kind) => scan.methods[kind].version === versions[kind]));
}

function animateIn(element, className) {
  element.classList.remove(className);
  void element.offsetWidth;
  element.classList.add(className);
}

function switchView(showHistory, focusTarget = null) {
  const wasHistory = !historyView.hidden;
  scanTab.setAttribute("aria-pressed", String(!showHistory));
  historyTab.setAttribute("aria-pressed", String(showHistory));
  scanView.hidden = showHistory;
  historyView.hidden = !showHistory;
  if (wasHistory !== showHistory) {
    animateIn(showHistory ? historyView : scanView, "enter");
    window.scrollTo(0, 0);
  }
  if (showHistory) renderHistory();
  focusTarget?.focus({ preventScroll: true });
}

function showError(code, details = {}) {
  activeError = code ? { code, ...details } : null;
  renderError();
}

function renderError() {
  const errors = messages[language].errors;
  const message = activeError ? (errors[activeError.code] ?? errors.scan_failed) : "";
  errorBox.textContent = typeof message === "function" ? message(activeError.limit) : message;
  errorBox.hidden = !message;
  if (activeError?.invalidInput) input.setAttribute("aria-invalid", "true");
  else input.removeAttribute("aria-invalid");
}

function renderSubmitLabel() {
  const copy = messages[language];
  byId("submit-label").textContent = pending ? copy.scanning : copy.start;
}

function setBusy(busy) {
  submit.disabled = busy;
  renderSubmitLabel();
  hero.dataset.scanning = String(busy);
  results.setAttribute("aria-busy", String(busy));
}

function renderResults(data, keepFeature = false, animate = true) {
  const copy = messages[language];
  const isHybrid = modeControl.value !== "vote";
  const visibleKinds = activeKinds(modeControl.value);
  methodsGrid.dataset.hybrid = String(isHybrid);
  latest = data;
  if (!keepFeature || !data) selectedFeature = null;
  verdict.dataset.tone = verdictTone(data);
  verdictLabel.textContent = data ? classification(data) : copy.waiting;
  votesLabel.hidden = !data || isHybrid;
  if (!votesLabel.hidden) votesLabel.textContent = copy.votes(data.votes);

  for (const kind of kinds) {
    const card = methodCards[kind];
    card.hidden = !visibleKinds.includes(kind);
    card.querySelector(".version").hidden = isHybrid;
    card.querySelector(".fixed-version").hidden = !isHybrid;
    const score = card.querySelector(".metric strong");
    const threshold = card.querySelector(".threshold");
    const label = card.querySelector(".method-state");
    const method = data?.methods[kind];
    if (!method) {
      score.textContent = "—";
      threshold.textContent = `${copy.threshold} —`;
      label.hidden = true;
      delete card.dataset.tone;
      card.style.removeProperty("--score");
      card.style.removeProperty("--cutoff");
      continue;
    }
    const format = kind === "rules" ? (number) => Number(number.toFixed(2)).toString() : percent;
    const scale = kind === "rules" ? method.scale : 1;
    const bar = (value) => `${Math.min(100, Math.max(0, value / scale * 100))}%`;

    score.textContent = format(method.score);
    threshold.textContent = `${copy.threshold} ${format(method.threshold)}`;
    if (method.high_threshold !== undefined) {
      threshold.textContent += ` · ${copy.highThreshold} ${format(method.high_threshold)}`;
    }
    label.textContent = method.phishing ? copy.flagged : copy.belowThreshold;
    label.hidden = false;
    card.dataset.tone = method.phishing ? "rule" : "low";
    card.style.setProperty("--score", bar(method.score));
    card.style.setProperty("--cutoff", bar(method.threshold));
    if (animate) animateIn(score, "result-enter");
  }

  byId("empty-features").hidden = Boolean(data);
  byId("feature-content").hidden = !data;
  byId("legend").hidden = !data;
  if (!data) return;
  renderFeatures(data);
  if (animate) animateIn(byId("feature-content"), "result-enter");
}

function renderFeatures(data) {
  const copy = messages[language];
  const fragment = document.createDocumentFragment();
  for (const part of data.parts) {
    const span = node("span", "url-fragment", part.text);
    span.dataset.tone = part.tone;
    fragment.append(span);
  }
  highlight.replaceChildren(fragment);

  const buttons = document.createDocumentFragment();
  for (const feature of data.features) {
    const label = copy.features[feature.key];
    const btn = node("button", "feature");
    btn.type = "button";
    btn.dataset.key = feature.key;
    btn.dataset.tone = feature.tone;
    const title = node("span", "feature-label");
    const dot = node("i", "state-dot");
    dot.setAttribute("aria-hidden", "true");
    title.append(dot, label);
    if (feature.tone !== "neutral") {
      const status = feature.tone === "rule" ? copy.ruleMatch : copy.suspiciousClue;
      title.append(node("span", "sr-only", ` · ${status}`));
    }
    btn.append(title, node("span", "feature-value", featureValue(feature.key, feature.value)));
    buttons.append(btn);
  }
  featureList.replaceChildren(buttons);
  renderFeatureSelection();
}

function renderFeatureSelection() {
  let hasSelection = false;
  for (const button of featureList.children) {
    button.setAttribute("aria-pressed", String(button.dataset.key === selectedFeature));
  }
  latest.parts.forEach((part, index) => {
    const selected = selectedFeature !== null && part.keys.includes(selectedFeature);
    highlight.children[index].classList.toggle("is-selected", selected);
    hasSelection ||= selected;
  });
  activeFeature.hidden = !selectedFeature;
  if (selectedFeature) {
    const copy = messages[language];
    const label = copy.features[selectedFeature];
    activeFeature.textContent = hasSelection ? label : `${label} · ${copy.noMatchingCharacters}`;
  }
}

function readHistory() {
  try {
    const entries = JSON.parse(localStorage.getItem(historyKey) || "[]");
    if (!Array.isArray(entries)) return [];
    return entries.filter((entry) => {
      const scan = entry?.scan;
      if (typeof scan?.url !== "string" || !Number.isFinite(entry.scannedAt)) return false;
      const mode = scanMode(scan);
      return Object.hasOwn(modeLabels, mode)
        && (mode === "vote" || ["alert", "review", "low_risk"].includes(scan.decision))
        && activeKinds(mode).every((kind) => typeof scan.methods?.[kind]?.version === "string")
        && Array.isArray(scan.features) && Array.isArray(scan.parts);
    });
  } catch {
    return [];
  }
}

function remember(scan) {
  const mode = scanMode(scan);
  const versions = Object.fromEntries(activeKinds(mode).map((kind) => [kind, scan.methods[kind].version]));
  savedHistory = [
    { scan, scannedAt: Date.now() },
    ...savedHistory.filter((item) => item.scan.url !== scan.url || !matchesChoice(item.scan, mode, versions)),
  ].slice(0, maxHistory);

  for (let count = savedHistory.length; count > 0; count = Math.floor(count / 2)) {
    try {
      localStorage.setItem(historyKey, JSON.stringify(savedHistory.slice(0, count)));
      break;
    } catch {
      // Keep this session's history and try persisting fewer entries.
    }
  }
  if (!historyView.hidden) renderHistory();
}

function renderHistory() {
  const copy = messages[language];
  const dateFormat = new Intl.DateTimeFormat(language, {
    month: language === "en" ? "short" : "2-digit",
    day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false,
  });
  const list = byId("history-list");
  byId("history-count").textContent = copy.historyCount(savedHistory.length);
  byId("history-table").hidden = savedHistory.length === 0;
  byId("history-empty").hidden = savedHistory.length !== 0;
  const entries = document.createDocumentFragment();

  for (const { scan, scannedAt } of savedHistory) {
    const item = node("li");
    const button = node("button", "history-entry");
    button.type = "button";
    const title = node("span", "history-url");
    const address = node("code", null, scan.url);
    address.dir = "ltr";
    address.title = scan.url;
    const mode = scanMode(scan);
    const versions = activeKinds(mode).map((kind) => `${copy[kind]} ${scan.methods[kind].version}`).join(" · ");
    const summary = mode === "vote" ? versions : `${copy[modeLabels[mode]]} · v3`;
    title.append(address, node("span", "history-versions", summary));

    const status = node("span", "history-result");
    status.dataset.tone = verdictTone(scan);
    const dot = node("i", "state-dot");
    dot.setAttribute("aria-hidden", "true");
    status.append(dot, classification(scan));
    const time = node("time", null, dateFormat.format(scannedAt));
    time.dateTime = new Date(scannedAt).toISOString();
    const chevron = node("span", "history-chevron");
    chevron.setAttribute("aria-hidden", "true");
    button.append(title, status, time, chevron);
    button.addEventListener("click", () => restore(scan));
    item.append(button);
    entries.append(item);
  }
  list.replaceChildren(entries);
}

function restore(scan) {
  pending?.controller.abort();
  pending = null;
  setBusy(false);
  showError("");
  input.value = scan.url;
  modeControl.value = scanMode(scan);
  if (modeControl.value === "vote") {
    for (const kind of kinds) selectors[kind].value = scan.methods[kind].version;
  }
  renderResults(scan);
  switchView(false, verdict);
}

async function runScan(value) {
  pending?.controller.abort();
  const url = value.trim();
  if (!url) {
    pending = null;
    setBusy(false);
    showError("url_required", { invalidInput: true });
    input.focus();
    return;
  }
  const mode = modeControl.value;
  const versions = mode === "vote" ? chosenVersions() : undefined;
  const controller = new AbortController();
  pending = { controller, url };
  const keepFeature = latest?.url === url;
  setBusy(true);
  showError("");

  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, mode, versions }),
      signal: controller.signal,
    });
    const result = await response.json();
    if (pending?.controller !== controller) return;
    if (!response.ok) {
      if (latest && !matchesChoice(latest, mode, versions)) renderResults(null);
      showError(result.code ?? "scan_failed", {
        invalidInput: result.code?.startsWith("url_"),
        limit: result.limit,
      });
      return;
    }
    renderResults(result, keepFeature);
    remember(result);
  } catch (error) {
    if (error.name === "AbortError" || pending?.controller !== controller) return;
    if (latest && !matchesChoice(latest, mode, versions)) renderResults(null);
    showError("service_unavailable");
  } finally {
    if (pending?.controller === controller) {
      pending = null;
      setBusy(false);
    }
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  runScan(input.value);
});
input.addEventListener("input", () => showError(""));
for (const button of document.querySelectorAll("[data-example]")) {
  button.addEventListener("click", () => {
    input.value = examples[button.dataset.example];
    runScan(input.value);
  });
}
for (const selector of [modeControl, ...Object.values(selectors)]) {
  selector.addEventListener("change", () => {
    const url = input.value.trim();
    const rerun = pending?.url === url || latest?.url === url;
    if (selector === modeControl) renderResults(null);
    if (rerun) {
      runScan(url);
    } else {
      pending?.controller.abort();
      pending = null;
      setBusy(false);
      if (latest) renderResults(null);
    }
  });
}
featureList.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-key]");
  if (!button || !latest) return;
  selectedFeature = selectedFeature === button.dataset.key ? null : button.dataset.key;
  renderFeatureSelection();
});
scanTab.addEventListener("click", () => switchView(false));
historyTab.addEventListener("click", () => switchView(true, byId("history-title")));
byId("back-to-scan").addEventListener("click", () => switchView(false, input));
byId("language").addEventListener("click", () => {
  const next = language === "en" ? "zh-CN" : "en";
  setLanguage(next);
  try {
    localStorage.setItem(languageKey, next);
  } catch {
    // The language remains set for the open page.
  }
});
setLanguage(language);
