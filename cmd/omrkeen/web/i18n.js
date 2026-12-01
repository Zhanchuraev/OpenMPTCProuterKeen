"use strict";

// Russian source strings are also the fallback before scripts have loaded.
const panelI18n = (() => {
  const en = {
    "Язык": "Language",
    "Подключение к панели…": "Connecting to the panel…",
    "Вход в панель": "Sign in",
    "Имя пользователя": "Username",
    "Пароль": "Password",
    "От 10 до 128 символов.": "Use 10 to 128 characters.",
    "Повторите пароль": "Confirm password",
    "Войти": "Sign in",
    "Меню": "Menu",
    "OpenMPTCProuterKeen, системный монитор": "OpenMPTCProuterKeen, system monitor",
    "Загрузка": "Loading",
    "Переключить тему": "Switch theme",
    "Выйти": "Sign out",
    "Закрыть меню": "Close menu",
    "Разделы панели": "Panel navigation",
    "Статус": "Status",
    "Системный монитор": "System monitor",
    "Интернет": "Internet",
    "Подключение MQVPN": "MQVPN connection",
    "Состояние туннеля и интернет-каналов роутера.": "Monitor the tunnel and your router’s internet uplinks.",
    "Обновить": "Refresh",
    "Туннель MQVPN": "MQVPN tunnel",
    "Запустить": "Start",
    "Остановить": "Stop",
    "Адрес сервера": "Server address",
    "Режим каналов": "Path scheduler",
    "Время запуска": "Started at",
    "Получено": "Received",
    "Отправлено": "Sent",
    "Интернет-каналы": "Internet uplinks",
    "Настроить": "Configure",
    "Канал": "Uplink",
    "Интерфейс": "Interface",
    "Путь MQVPN": "MQVPN path",
    "Трафик": "Traffic",
    "Выберите интерфейсы провайдеров в настройках подключения.": "Select your ISP interfaces in connection settings.",
    "Настройте сервер и выберите интерфейсы провайдеров для туннеля.": "Set up the server and choose the ISP interfaces for this tunnel.",
    "Для изменения параметров остановите туннель в системном мониторе.": "Stop the tunnel in the system monitor to edit its settings.",
    "Сервер": "Server",
    "Адрес сервера и порт UDP": "Server IPv4 address and UDP port",
    "Имя сервера TLS": "TLS server name",
    "Домен, указанный в сертификате сервера.": "Domain name listed in the server certificate.",
    "Ключ MQVPN": "MQVPN authentication key",
    "Доверенный сертификат": "Trusted certificate",
    "Сертификат сервера или CA (PEM)": "Server or CA certificate (PEM)",
    "Если поле пустое, используются системные корневые сертификаты Entware.": "Leave empty to use Entware’s system root certificates.",
    "Добавьте интерфейс каждого провайдера, который должен участвовать в соединении.": "Add the interface of each ISP you want to use for this connection.",
    "Добавить канал": "Add uplink",
    "Сохранить параметры": "Save settings",
    "Балансировка нагрузки": "Load balancing",
    "MQVPN распределяет трафик между доступными каналами.": "MQVPN distributes traffic across available paths.",
    "Балансировка с закреплением UDP": "Load balancing with UDP pinning",
    "TCP распределяется между каналами. UDP-поток сохраняет привязку к выбранному пути.": "TCP uses multiple paths. Each UDP flow stays on its selected path.",
    "Минимальная задержка": "Lowest latency",
    "MQVPN выбирает доступный путь с наименьшим временем отклика.": "MQVPN selects the available path with the lowest round-trip time.",
    "Остановлен": "Stopped",
    "Подключение": "Connecting",
    "Подключён": "Connected",
    "Останавливается": "Stopping",
    "Ошибка": "Error",
    "Ошибка сервера": "Server error",
    "Сервер вернул неизвестный формат ответа.": "The server returned an unexpected response.",
    "Нет связи с панелью. Проверьте подключение к роутеру.": "The panel is unreachable. Check your connection to the router.",
    "Включить светлую тему": "Use light theme",
    "Включить тёмную тему": "Use dark theme",
    "Создание учётной записи": "Create an account",
    "Создать учётную запись": "Create account",
    "Имя пользователя может содержать латинские буквы, цифры, точку, дефис и подчёркивание.": "Use letters A–Z, numbers, periods, hyphens or underscores for the username.",
    "Введите пароль длиной от 10 до 128 символов.": "Enter a password between 10 and 128 characters.",
    "Введённые пароли различаются.": "The passwords do not match.",
    "Заполните это поле.": "Fill in this field.",
    "Выберите интерфейс из списка.": "Choose an interface from the list.",
    "Сессия завершена. Войдите в панель снова.": "Your session has ended. Sign in again.",
    "Б": "B", "КБ": "KB", "МБ": "MB", "ГБ": "GB", "ТБ": "TB", "мс": "ms",
    "Интерфейс выключен": "Interface down",
    "Интерфейс отсутствует": "Interface missing",
    "Ожидание данных": "Awaiting telemetry",
    "Туннель остановлен": "Tunnel stopped",
    "Активен": "Active",
    "Ожидает": "Pending",
    "Нестабилен": "Degraded",
    "В резерве": "Standby",
    "Закрыт": "Closed",
    "Нет данных": "No data",
    "Состояние неизвестно": "Unknown state",
    "Не задан": "Not configured",
    "Исполняемый файл MQVPN недоступен. Проверьте установку клиента на роутере.": "MQVPN is unavailable. Check the client installation on your router.",
    "Укажите сервер, ключ и интерфейсы провайдеров в настройках подключения.": "Set the server, authentication key and ISP interfaces in connection settings.",
    "Нет актуальных данных": "Status unavailable",
    "Выберите интерфейс": "Choose an interface",
    "без IPv4": "no IPv4",
    "недоступен": "unavailable",
    "Название провайдера": "ISP name",
    "Убрать": "Remove",
    "Название канала": "Uplink name",
    "Ключ сохранён. Чтобы заменить его, введите новый.": "A key is saved. Enter a new key to replace it.",
    "Введите общий ключ, заданный на сервере MQVPN.": "Enter the shared key configured on the MQVPN server.",
    "Добавьте хотя бы один интернет-канал.": "Add at least one internet uplink.",
    "Каждый интерфейс должен участвовать в соединении один раз.": "Each interface can only be used once.",
    "Параметры подключения сохранены.": "Connection settings saved.",
    "Повторить": "Retry",
    "Политика Keenetic": "Keenetic policy",
    "Назначьте политику OpenMPTCProuterKeen нужным клиентам в веб-конфигураторе роутера в разделе «Приоритеты подключений → Применение политик». Если туннель недоступен, эти клиенты будут ждать его восстановления.": "In the router web interface, go to Connection policies → Policy bindings and assign OpenMPTCProuterKeen to the devices you choose. If the tunnel goes down, these devices wait for it to recover.",
    "Проверить состояние": "Check status",
    "Проверка политики…": "Checking policy…",
    "Политика не создана.": "Policy has not been created.",
    "Политика включена.": "Policy is enabled.",
    "Политика создана, но службе требуется восстановление.": "The policy exists, but its service needs recovery.",
    "Не удалось определить состояние политики.": "Policy status is unknown.",
    "Модуль политик Keenetic недоступен.": "The Keenetic policy helper is unavailable.",
    "Создать политику": "Create policy",
    "Восстановить политику": "Restore policy",
    "Удалить политику": "Remove policy"
  };
  let language;
  try { language = localStorage.getItem("omrkeen-language"); } catch { /* Optional display preference. */ }
  if (!["ru", "en"].includes(language)) language = navigator.language.toLowerCase().startsWith("ru") ? "ru" : "en";
  const text = value => language === "en" && Object.hasOwn(en, value) ? en[value] : value;

  const staticLabels = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const element = walker.currentNode;
    const value = element.nodeValue.trim();
    if (Object.hasOwn(en, value)) {
      const source = element.nodeValue;
      staticLabels.push(() => { element.nodeValue = source.replace(value, () => text(value)); });
    }
  }
  for (const element of document.querySelectorAll("[aria-label],[title],[placeholder]")) {
    for (const attr of ["aria-label", "title", "placeholder"]) {
      const source = element.getAttribute(attr);
      if (source && Object.hasOwn(en, source)) staticLabels.push(() => element.setAttribute(attr, text(source)));
    }
  }
  function apply(lang, remember = false) {
    language = lang;
    document.documentElement.lang = lang;
    if (remember) { try { localStorage.setItem("omrkeen-language", language); } catch { /* nonessential */ } }
    for (const label of staticLabels) label();
    for (const button of document.querySelectorAll("[data-lang]")) {
      button.setAttribute("aria-pressed", String(button.dataset.lang === lang));
    }
  }
  apply(language);
  return {text, apply, get language() { return language; }};
})();
