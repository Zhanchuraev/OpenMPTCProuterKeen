"use strict";

const byId = id => document.getElementById(id);
const t = panelI18n.text;
const modes = {
  wlb: ["Балансировка нагрузки", "MQVPN распределяет трафик между доступными каналами."],
  wlb_udp_pin: ["Балансировка с закреплением UDP", "TCP распределяется между каналами. UDP-поток сохраняет привязку к выбранному пути."],
  minrtt: ["Минимальная задержка", "MQVPN выбирает доступный путь с наименьшим временем отклика."]
};
const tunnelStates = {
  stopped: ["Остановлен", ""], connecting: ["Подключение", "connecting"],
  connected: ["Подключён", "connected"], stopping: ["Останавливается", "stopping"],
  error: ["Ошибка", "failed"]
};
const policyStates = {
  disabled: "Политика не создана.",
  enabled: "Политика включена.",
  degraded: "Политика создана, но службе требуется восстановление.",
  unavailable: "Модуль политик Keenetic недоступен.",
  unknown: "Не удалось определить состояние политики."
};
const state = {
  session: null, config: null, status: null, busy: false, dirty: false,
  policy: null, policyBusy: false,
  epoch: 0, refreshSequence: 0, timer: null, lastReadOK: false
};
let fmt, dateFmt;
function formatters() {
  fmt = new Intl.NumberFormat(panelI18n.language, {maximumFractionDigits: 2});
  dateFmt = new Intl.DateTimeFormat(panelI18n.language, {dateStyle: "short", timeStyle: "medium"});
}
formatters();

function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value !== undefined) element.textContent = value;
  if (className) element.className = className;
  return element;
}

function message(id, text = "") {
  const el = byId(id);
  el.textContent = t(text);
  el.hidden = !text;
}

function showState(el, text, tone) {
  el.className = (el.id === "header-state" ? "header-state " : "state ") + (tone || "");
  const dot = node("i", undefined, "dot");
  dot.setAttribute("aria-hidden", "true");
  el.replaceChildren(dot, node("span", t(text)));
}

async function api(path, method = "GET", data, csrf = state.session?.csrf) {
  const headers = {Accept: "application/json", "Accept-Language": panelI18n.language};
  const options = {method, headers, credentials: "same-origin", cache: "no-store"};
  if (method !== "GET") {
    headers["Content-Type"] = "application/json";
    if (csrf) headers["X-CSRF-Token"] = csrf;
    options.body = JSON.stringify(data || {});
  }
  const response = await fetch("/api/" + path, options);
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const error = new Error(body?.error || t("Ошибка сервера") + " (" + response.status + ").");
    error.httpStatus = response.status;
    throw error;
  }
  if (body === null && response.status !== 204) throw new Error("Сервер вернул неизвестный формат ответа.");
  return body;
}

function errorText(error) {
  return t(error instanceof TypeError ? "Нет связи с панелью. Проверьте подключение к роутеру." : error.message);
}

function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const next = t(theme === "dark" ? "Включить светлую тему" : "Включить тёмную тему");
  byId("theme").title = next;
  byId("theme").setAttribute("aria-label", next);
}
try { setTheme(localStorage.getItem("omrkeen-theme") === "light" ? "light" : "dark"); }
catch { setTheme("dark"); }
byId("theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  setTheme(next);
  try { localStorage.setItem("omrkeen-theme", next); } catch { /* Optional display preference. */ }
});

function closeMenu() {
  document.body.classList.remove("menu-open");
  byId("backdrop").hidden = true;
  byId("menu-button").setAttribute("aria-expanded", "false");
}
byId("menu-button").addEventListener("click", () => {
  if (!byId("backdrop").hidden) return closeMenu();
  document.body.classList.add("menu-open");
  byId("backdrop").hidden = false;
  byId("menu-button").setAttribute("aria-expanded", "true");
});
byId("backdrop").addEventListener("click", closeMenu);
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !byId("backdrop").hidden) {
    closeMenu();
    byId("menu-button").focus();
  }
});
window.matchMedia("(min-width: 761px)").addEventListener("change", closeMenu);

function navigate() {
  const page = location.hash === "#connection" ? "connection" : "monitor";
  for (const id of ["monitor", "connection"]) {
    byId(id).hidden = page !== id;
    const link = document.querySelector('nav a[href="#' + id + '"]');
    if (id === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  document.title = t(page === "monitor" ? "Системный монитор" : "Подключение MQVPN") + " — OpenMPTCProuterKeen";
  closeMenu();
  if (page === "connection" && state.session?.authenticated && !state.policy && !state.policyBusy) checkPolicy();
}
window.addEventListener("hashchange", navigate);
document.querySelector("nav").addEventListener("click", closeMenu);

function authLabels() {
  const setup = Boolean(state.session?.setupRequired);
  byId("auth-title").textContent = t(setup ? "Создание учётной записи" : "Вход в панель");
  byId("submit-auth").textContent = t(setup ? "Создать учётную запись" : "Войти");
}
function sessionScreen(session) {
  state.epoch++;
  clearTimeout(state.timer);
  state.session = session;
  state.busy = false;
  state.dirty = false;
  state.lastReadOK = false;
  state.config = null;
  state.status = null;
  state.policy = null;
  state.policyBusy = false;
  message("policy-error");
  byId("auth-form").reset();
  byId("config-form").reset();
  byId("paths").replaceChildren();
  byId("channels").replaceChildren();
  byId("auth-error").textContent = "";
  message("error"); message("notice");
  byId("loading").hidden = true;
  byId("auth").hidden = session.authenticated;
  byId("app").hidden = !session.authenticated;
  if (session.authenticated) {
    navigate();
    controls();
    refresh({config: true});
    return;
  }
  const setup = Boolean(session.setupRequired);
  document.title = "OpenMPTCProuterKeen";
  authLabels();
  byId("submit-auth").disabled = false;
  for (const id of ["repeat-field", "password-help"]) byId(id).hidden = !setup;
  byId("repeat-password").required = setup;
  byId("password").autocomplete = setup ? "new-password" : "current-password";
  byId("username").focus();
}

byId("auth-form").addEventListener("submit", async event => {
  event.preventDefault();
  const setup = Boolean(state.session?.setupRequired);
  const username = byId("username").value.trim();
  const password = byId("password").value;
  const error = byId("auth-error");
  if (setup && !/^[A-Za-z0-9._-]{1,48}$/.test(username)) {
    error.textContent = t("Имя пользователя может содержать латинские буквы, цифры, точку, дефис и подчёркивание.");
    return byId("username").focus();
  }
  if (setup && ([...password].length < 10 || [...password].length > 128)) {
    error.textContent = t("Введите пароль длиной от 10 до 128 символов.");
    return byId("password").focus();
  }
  if (setup && password !== byId("repeat-password").value) {
    error.textContent = t("Введённые пароли различаются.");
    return byId("repeat-password").focus();
  }
  error.textContent = "";
  byId("submit-auth").disabled = true;
  try {
    const payload = {username, password};
    if (setup) payload.confirmPassword = byId("repeat-password").value;
    const session = await api(setup ? "setup" : "login", "POST", payload, null);
    sessionScreen(session);
  } catch (failure) { error.textContent = errorText(failure); }
  finally { byId("submit-auth").disabled = false; }
});

function onFailure(failure) {
  if (failure.httpStatus === 401) {
    sessionScreen({authenticated: false, setupRequired: false});
    byId("auth-error").textContent = t("Сессия завершена. Войдите в панель снова.");
  } else {
    message("error", errorText(failure));
  }
}

function controls() {
  const config = state.config;
  const status = state.status;
  const waiting = state.busy || !state.lastReadOK;
  const locked = Boolean(status?.running);
  byId("config-fields").disabled = waiting || !config || locked;
  byId("lock-hint").hidden = !locked;
  byId("stop").hidden = !locked;
  byId("start").hidden = locked;
  byId("start").disabled = waiting || !status?.engineAvailable || !config?.server || !config?.paths?.length || !config?.hasAuthKey;
  byId("stop").disabled = waiting || status?.state === "stopping";
  byId("refresh").disabled = state.busy;
  byId("logout").disabled = state.busy;
  renderPolicy();
}

function renderPolicy() {
  const key = state.policy;
  const waiting = state.busy || state.policyBusy;
  byId("policy-state").textContent = t(state.policyBusy ? "Проверка политики…" : (policyStates[key] || "Нет данных"));
  byId("policy-enable").hidden = key !== "disabled" && key !== "degraded";
  byId("policy-enable").textContent = t(key === "degraded" ? "Восстановить политику" : "Создать политику");
  byId("policy-disable").hidden = key !== "enabled" && key !== "degraded";
  for (const id of ["policy-enable", "policy-disable", "policy-refresh"]) byId(id).disabled = waiting;
}

async function checkPolicy(change) {
  if (state.policyBusy || !state.session?.authenticated) return;
  const epoch = state.epoch;
  state.policyBusy = true;
  message("policy-error");
  renderPolicy();
  try {
    const data = change ? await api("policy", "POST", {action: change}) : await api("policy");
    if (epoch === state.epoch) state.policy = data.state;
  } catch (failure) {
    if (epoch !== state.epoch) return;
    if (failure.httpStatus === 401) {
      onFailure(failure);
      return;
    }
    if (!change) state.policy = "unknown";
    message("policy-error", errorText(failure));
  } finally {
    if (epoch === state.epoch) { state.policyBusy = false; renderPolicy(); }
  }
}
byId("policy-refresh").addEventListener("click", () => checkPolicy());
byId("policy-enable").addEventListener("click", () => action(() => checkPolicy("enable")));
byId("policy-disable").addEventListener("click", () => action(() => checkPolicy("disable")));

function bytes(n) {
  if (!Number.isFinite(n) || n < 0) return "—";
  const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let index = 0;
  while (n >= 1000 && index < units.length - 1) { n /= 1000; index++; }
  return fmt.format(n) + " " + t(units[index]);
}

function drawChannels(config, status) {
  const tbody = byId("channels");
  const paths = config?.paths || [];
  byId("empty").hidden = paths.length > 0;
  tbody.closest(".table-wrap").hidden = !paths.length;
  const rows = [];
  for (const path of paths) {
    const row = node("tr");
    const iface = status?.interfaces?.find(item => item.name === path.interface);
    const telemetry = status?.pathStats?.[path.interface];
    const name = node("td");
    name.append(node("strong", path.label || path.interface, "cell-name"));
    const address = node("td", path.interface);
    address.append(node("span", iface?.ipv4?.join(", ") || "—", "cell-detail"));
    const link = node("span");
    if (!iface?.up) showState(link, iface ? "Интерфейс выключен" : "Интерфейс отсутствует", "");
    else if (!telemetry) showState(link, status?.running ? "Ожидание данных" : "Туннель остановлен", "");
    else {
      const pathState = String(telemetry.state || "").toUpperCase();
      const labels = {ACTIVE: "Активен", PENDING: "Ожидает", DEGRADED: "Нестабилен", STANDBY: "В резерве", CLOSED: "Закрыт"};
      const tone = pathState === "ACTIVE" ? "connected" : pathState === "DEGRADED" ? "connecting" : "";
      showState(link, labels[pathState] || pathState || "Нет данных", tone);
    }
    const stateCell = node("td"); stateCell.append(link);
    const rtt = Number.isFinite(telemetry?.rttMs) && telemetry.rttMs > 0 ? fmt.format(telemetry.rttMs) + " " + t("мс") : "—";
    const traffic = node("td", "—", "numeric");
    if (telemetry) {
      const incoming = node("span", "↓ " + bytes(telemetry.rxBytes));
      const outgoing = node("span", "↑ " + bytes(telemetry.txBytes), "cell-detail");
      incoming.title = t("Получено"); outgoing.title = t("Отправлено");
      traffic.replaceChildren(incoming, outgoing);
    }
    row.append(name, address, stateCell, node("td", rtt, "numeric"), traffic);
    rows.push(row);
  }
  tbody.replaceChildren(...rows);
}

function renderStatus() {
  const status = state.status, config = state.config;
  if (!status || !config) return;
  const [label, tone] = tunnelStates[status.state] || ["Состояние неизвестно", ""];
  showState(byId("header-state"), label, tone);
  showState(byId("tunnel-state"), label, tone);
  byId("fact-server").textContent = config.server || t("Не задан");
  byId("fact-mode").textContent = t(modes[config.scheduler]?.[0]) || config.scheduler || "—";
  const start = status.startedAt && new Date(status.startedAt);
  byId("fact-since").textContent = status.running && start && Number.isFinite(start.getTime()) ? dateFmt.format(start) : "—";
  byId("traffic").hidden = !status.stats;
  if (status.stats) {
    byId("rx").textContent = bytes(status.stats.rxBytes);
    byId("tx").textContent = bytes(status.stats.txBytes);
  }
  let hint = "";
  if (!status.engineAvailable) hint = "Исполняемый файл MQVPN недоступен. Проверьте установку клиента на роутере.";
  else if (!config.server || !config.hasAuthKey || !(config.paths || []).length) hint = "Укажите сервер, ключ и интерфейсы провайдеров в настройках подключения.";
  message("engine-hint", hint); message("last-error", status.lastError || "");
  drawChannels(config, status);
  controls();
}

function scheduleRefresh() {
  clearTimeout(state.timer);
  if (!state.session?.authenticated || document.hidden) return;
  state.timer = setTimeout(() => refresh({config: !state.config}), 5000);
}
async function refresh(options = {}) {
  const epoch = state.epoch, sequence = ++state.refreshSequence;
  clearTimeout(state.timer);
  try {
    const requests = [api("status")];
    if (options.config) requests.push(api("config"));
    const [status, config] = await Promise.all(requests);
    if (epoch !== state.epoch || sequence !== state.refreshSequence) return;
    state.status = status;
    state.lastReadOK = true;
    if (config) {
      state.config = config;
      if (!state.dirty) fillConfig(config);
    }
    if (options.manual || byId("error").dataset.source === "refresh") message("error");
    byId("error").dataset.source = "";
    renderStatus();
  } catch (failure) {
    if (epoch !== state.epoch || sequence !== state.refreshSequence) return;
    state.lastReadOK = false;
    for (const id of ["header-state", "tunnel-state"]) showState(byId(id), "Нет актуальных данных", "failed");
    onFailure(failure);
    byId("error").dataset.source = "refresh";
    controls();
  } finally { if (epoch === state.epoch && sequence === state.refreshSequence) scheduleRefresh(); }
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) clearTimeout(state.timer);
  else if (state.session?.authenticated && !state.busy) refresh({config: !state.config});
});
byId("refresh").addEventListener("click", () => refresh({config: true, manual: true}));

function field(title, control) {
  const label = node("label", undefined, "field");
  label.append(node("span", t(title)), control);
  return label;
}
function addPath(initial = {}) {
  const row = node("div", undefined, "path-editor");
  const iface = node("select"); iface.required = true; iface.name = "interface";
  iface.append(new Option(t("Выберите интерфейс"), ""));
  const names = new Set((state.status?.interfaces || []).map(item => item.name));
  if (initial.interface) names.add(initial.interface);
  for (const name of names) {
    const system = state.status?.interfaces?.find(item => item.name === name);
    const hint = system?.ipv4?.length ? system.ipv4.join(", ") : t(system?.up ? "без IPv4" : "недоступен");
    iface.append(new Option(name + " · " + hint, name));
  }
  iface.value = initial.interface || "";
  const alias = node("input"); alias.name = "label"; alias.maxLength = 64;
  alias.placeholder = t("Название провайдера"); alias.value = initial.label || "";
  const remove = node("button", t("Убрать"), "remove"); remove.type = "button";
  remove.addEventListener("click", () => { row.remove(); edited(); enableAdd(); byId("add-path").focus(); });
  row.append(field("Интерфейс", iface), field("Название канала", alias), remove);
  byId("paths").append(row);
  enableAdd();
  return iface;
}
function enableAdd() { byId("add-path").disabled = byId("paths").children.length >= 8; }
function modeHelp() { byId("mode-help").textContent = t(modes[byId("scheduler").value]?.[1]) || ""; }
function modeOptions() {
  const select = byId("scheduler");
  const selected = select.value;
  select.replaceChildren(...Object.entries(modes).map(([v,[title]]) => new Option(t(title),v)));
  if (selected) select.value = selected;
  modeHelp();
}
modeOptions();
byId("scheduler").addEventListener("change", modeHelp);
byId("add-path").addEventListener("click", () => { const iface = addPath(); edited(); iface.focus(); });
function edited() { state.dirty = true; message("notice"); }
byId("config-form").addEventListener("input", edited);
for (const form of [byId("auth-form"), byId("config-form")]) {
  form.addEventListener("invalid", event => {
    const control = event.target;
    if (control.validity.valueMissing) {
      control.setCustomValidity(t(control.tagName === "SELECT" ? "Выберите интерфейс из списка." : "Заполните это поле."));
    }
  }, true);
  form.addEventListener("input", event => event.target.setCustomValidity?.(""));
}
function keyHint(config) {
  byId("key-hint").textContent = t(config.hasAuthKey ? "Ключ сохранён. Чтобы заменить его, введите новый." : "Введите общий ключ, заданный на сервере MQVPN.");
}
function fillConfig(config) {
  byId("server").value = config.server || "";
  byId("server-name").value = config.serverName || "";
  byId("auth-key").value = "";
  byId("auth-key").required = !config.hasAuthKey;
  keyHint(config);
  byId("certificate").value = config.certificate || "";
  byId("cert-options").open = Boolean(config.certificate);
  byId("scheduler").value = config.scheduler || "wlb";
  modeHelp();
  byId("paths").replaceChildren();
  for (const path of config.paths || []) addPath(path);
  if (!(config.paths || []).length) addPath();
}

async function action(work) {
  if (state.busy) return;
  const epoch = state.epoch;
  state.busy = true;
  ++state.refreshSequence;
  clearTimeout(state.timer);
  controls();
  message("error"); message("notice"); byId("error").dataset.source = "";
  try { await work(); }
  catch (failure) { if (epoch === state.epoch) onFailure(failure); }
  finally {
    if (epoch === state.epoch) {
      state.busy = false; controls();
      await refresh({config: !state.config});
    }
  }
}
byId("start").addEventListener("click", () => action(async () => { await api("start", "POST"); }));
byId("stop").addEventListener("click", () => action(async () => { await api("stop", "POST"); }));
byId("logout").addEventListener("click", () => action(async () => {
  await api("logout", "POST");
  sessionScreen({authenticated: false, setupRequired: false});
}));
byId("config-form").addEventListener("submit", event => {
  event.preventDefault();
  action(async () => {
    const paths = Array.from(byId("paths").children, row => ({
      interface: row.querySelector("[name=interface]").value, label: row.querySelector("[name=label]").value.trim()
    }));
    if (!paths.length) throw new Error("Добавьте хотя бы один интернет-канал.");
    if (new Set(paths.map(p => p.interface)).size !== paths.length) throw new Error("Каждый интерфейс должен участвовать в соединении один раз.");
    const next = {server: byId("server").value.trim(), serverName: byId("server-name").value.trim(),
      scheduler: byId("scheduler").value, paths, certificate: byId("certificate").value.trim()};
    if (byId("auth-key").value) next.authKey = byId("auth-key").value;
    const saved = await api("config", "PUT", next);
    state.config = saved;
    state.dirty = false;
    fillConfig(saved);
    renderStatus();
    message("notice", "Параметры подключения сохранены.");
  });
});

async function boot() {
  try { sessionScreen(await api("session")); }
  catch (failure) {
    const retry = node("button", t("Повторить")); retry.type = "button";
    retry.addEventListener("click", () => { retry.disabled = true; boot(); });
    byId("loading").replaceChildren(node("p", errorText(failure)), retry);
  }
}
for (const button of document.querySelectorAll("[data-lang]")) {
  button.addEventListener("click", () => {
    if (button.dataset.lang === panelI18n.language) return;
    panelI18n.apply(button.dataset.lang, true);
    for (const control of document.querySelectorAll("input,select,textarea")) control.setCustomValidity("");
    formatters();
    setTheme(document.documentElement.dataset.theme);
    if (!state.session?.authenticated) {
      authLabels();
      byId("auth-error").textContent = "";
      return;
    }
    message("error"); message("notice"); navigate();
    modeOptions();
    if (state.config) keyHint(state.config);
    const paths = Array.from(byId("paths").children, row => ({
      interface: row.querySelector("[name=interface]").value, label: row.querySelector("[name=label]").value
    }));
    byId("paths").replaceChildren();
    for (const path of paths) addPath(path);
    renderStatus();
    if (!state.busy) refresh({config: !state.config});
  });
}
boot();
