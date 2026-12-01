package main

import "strings"

var translations = map[string]string{
	"Неизвестное действие с политикой.":          "Unknown policy action.",
	"Дождитесь завершения операции с политикой.": "Wait for the current policy operation to finish.",
	"Модуль политик Keenetic недоступен.":        "The Keenetic policy helper is unavailable.",
	"Перенесите привязанные устройства и сегменты в другую политику Keenetic, затем повторите удаление.":      "Move the assigned devices and network segments to another Keenetic policy, then try removing this policy again.",
	"Не удалось изменить политику Keenetic. Проверьте её состояние.":                                          "The Keenetic policy change failed. Check its current state.",
	"Укажите IPv4 и UDP-порт сервера в формате IP:порт.":                                                      "Enter the server IPv4 address and UDP port as IP:port.",
	"Укажите доменное имя из TLS-сертификата сервера.":                                                        "Enter the DNS name on the server TLS certificate.",
	"Некорректное доменное имя TLS.":                                                                          "Invalid TLS server name.",
	"Неизвестный алгоритм распределения.":                                                                     "Unknown scheduler.",
	"Выберите от одного до восьми интерфейсов.":                                                               "Select between one and eight interfaces.",
	"Название канала должно содержать до 64 печатных символов.":                                               "A link name can contain up to 64 printable characters.",
	"Укажите ключ MQVPN из 1–255 печатных символов ASCII без пробелов.":                                       "Enter an MQVPN key containing 1 to 255 printable ASCII characters without spaces.",
	"Сертификат слишком большой.":                                                                             "The certificate is too large.",
	"Ожидается публичный сертификат в формате PEM.":                                                           "A public certificate in PEM format is required.",
	"Некорректный PEM-сертификат.":                                                                            "Invalid PEM certificate.",
	"Некорректный сертификат X.509.":                                                                          "Invalid X.509 certificate.",
	"Остановите туннель перед изменением настроек.":                                                           "Stop the tunnel before changing its settings.",
	"Дождитесь остановки туннеля.":                                                                            "Wait for the tunnel to stop.",
	"Интерфейс omrkeen0 уже занят.":                                                                           "The omrkeen0 interface is already in use.",
	"Исполняемый файл MQVPN недоступен.":                                                                      "The MQVPN executable is unavailable.",
	"Не найден набор CA Entware. Установите ca-bundle или задайте CA в панели.":                               "Entware CA bundle is missing. Install ca-bundle or supply a CA certificate in the panel.",
	"Ошибка проверки TLS-сертификата сервера.":                                                                "Server TLS certificate verification failed.",
	"Сервер отклонил аутентификацию MQVPN.":                                                                   "The server rejected MQVPN authentication.",
	"MQVPN не смог настроить интерфейс TUN.":                                                                  "MQVPN could not configure the TUN interface.",
	"Не удалось привязать UDP-сокет к выбранному интерфейсу.":                                                 "Could not bind the UDP socket to the selected interface.",
	"MQVPN ещё завершает работу.":                                                                             "MQVPN is still stopping.",
	"Подождите и повторите вход.":                                                                             "Please wait and try signing in again.",
	"Слишком много попыток. Повторите через минуту.":                                                          "Too many attempts. Try again in a minute.",
	"Учётная запись уже создана.":                                                                             "The account already exists.",
	"Требуется первоначальная настройка.":                                                                     "First-time setup is required.",
	"Проверьте данные для входа.":                                                                             "Check the credentials and try again.",
	"Логин: от 1 до 48 знаков A–Z, a–z, 0–9, точки, дефиса или подчёркивания. Пароль: от 10 до 128 символов.": "Use 1–48 Latin letters, digits, dots, hyphens or underscores for the username and 10–128 characters for the password.",
	"Введённые пароли различаются.":                                                                           "The passwords do not match.",
	"Не удалось сохранить учётную запись.":                                                                    "Could not save the account.",
	"Некорректный JSON.":                                                                                      "Invalid JSON.",
	"Не удалось получить состояние интерфейсов.":                                                              "Could not read the network interfaces.",
	"Неизвестный метод API.":                                                                                  "Unknown API operation.",
	"Открывайте панель по её локальному IP-адресу.":                                                           "Open the panel using its configured local IP address.",
	"Требуется application/json.":                                                                             "Content-Type must be application/json.",
	"Запрос с другого сайта отклонён.":                                                                        "Cross-origin request rejected.",
	"Войдите в панель.":                                                                                       "Sign in to the panel.",
	"Обновите страницу для подтверждения запроса.":                                                            "Reload the page and retry the request.",
}

func english(msg string) string {
	if s, ok := translations[msg]; ok {
		return s
	}
	if strings.HasPrefix(msg, "Недоступный или повторяющийся интерфейс ") {
		return "Unavailable or duplicate interface " + strings.TrimPrefix(msg, "Недоступный или повторяющийся интерфейс ")
	}
	if strings.HasPrefix(msg, "Процесс MQVPN завершился ") {
		return "The MQVPN process exited " + strings.TrimPrefix(msg, "Процесс MQVPN завершился ")
	}
	return msg
}
