"""Operator-facing descriptions for installer progress."""
from datetime import datetime

STAGE_LABELS = {
    "SETUP": "Установка Endpoint Agent",
    "PREFLIGHT": "Проверка системы и установочных файлов",
    "PREPARATION": "Подготовка системы",
    "PACKAGE": "Установка пакетов",
    "ENROLLMENT": "Регистрация устройства",
    "PROVISIONING": "Настройка агента",
    "SUPPORT": "Подготовка службы поддержки",
    "SERVICE": "Проверка службы агента",
    "VERIFICATION": "Проверка установки и подключения",
    "OBSERVER": "Проверка компонента обновления",
}
STATUS_LABELS = {
    "COMPLETED": "Endpoint Agent установлен",
    "UPDATED": "Endpoint Agent обновлён",
    "REPAIRED": "Endpoint Agent восстановлен",
    "ALREADY_INSTALLED": "Endpoint Agent уже установлен",
    "UNINSTALLED": "Endpoint Agent удалён",
    "REBOOT_REQUIRED": "Для завершения требуется перезагрузка",
    "WAITING_APPROVAL": "Ожидается подтверждение администратора",
    "WAITING_ADMINISTRATOR": "Подтвердите права администратора в системном окне",
    "REVIEW_REQUIRED": "Требуется подтверждение администратора",
    "WAITING_WSS": "Ожидается подключение агента к серверу",
    "REGISTRATION_PENDING": "Пакеты установлены. Регистрация ещё не завершена",
    "PENDING": "Установка требует проверки",
    "REFUSED": "Проверка перед установкой не пройдена",
    "AUTHORIZATION_CANCELLED": "Подтверждение прав администратора отменено",
    "AUTHORIZATION_FAILED": "Не удалось получить права администратора",
    "START_FAILED": "Не удалось запустить установщик",
    "UPDATE_IN_PROGRESS": "Уже выполняется другая установка или обновление",
    "ROLLED_BACK": "Предыдущая версия восстановлена",
    "OBSERVER_CLEANUP_INCOMPLETE": "Агент удалён. Требуется очистка задачи EndpointSetupUpdater",
    "SUPPORT_CLEANUP_INCOMPLETE": "Агент удалён. Требуется очистка службы поддержки",
}
DETAIL_LABELS = {
    "APPROVAL_TIMEOUT": "Время ожидания решения истекло. Попросите администратора проверить запрос в разделе «Регистрация устройств».",
    "ACTIVE_CORE_DIFFERS_FROM_RPM": "Активная версия Core отличается от установленного RPM. Перед обновлением верните версию из RPM.",
    "AMBIGUOUS_CAMPAIGN": "Устройству подходят несколько кампаний. Администратору нужно проверить их сети и разрешённые версии.",
    "CHECK_NATIVE_JOURNAL": "Перед повторным запуском попросите администратора проверить журнал нативной установки.",
    "CONFIGURATION_DIRECTORY_INVALID": "Каталог /etc/endpoint-agent должен принадлежать root:root и иметь права 0755.",
    "DISK_INSUFFICIENT": "Освободите место для установки и восстановления предыдущей версии.",
    "MEDIA_VERIFICATION_FAILED": "Проверьте подписи и контрольные суммы установочного комплекта.",
    "MSI_EVIDENCE_FAILED": "Перед повторным запуском попросите администратора проверить журнал MSI и состояние установки.",
    "NATIVE_DURABILITY_REBOOT_REQUIRED": "Выполните штатную перезагрузку перед восстановлением установки.",
    "NO_MATCHING_CAMPAIGN": "Подходящая кампания не найдена. Проверьте сеть устройства, версию установщика и параметры кампании.",
    "SERVICE_NOT_RUNNING": "Проверьте службу EndpointAgent и журнал установки.",
    "SERVICE_RUNNING_TRAY_START_FAILED": "Служба работает. Значок агента может появиться после повторного входа в Windows.",
    "SERVICE_RUNNING_USER_SENSOR_START_FAILED": "Служба работает. Датчик пользователя может запуститься после повторного входа в Windows.",
    "SERVICE_RUNNING_USER_COMPANIONS_START_FAILED": "Служба работает. Повторите вход в Windows для запуска значка агента и датчика пользователя.",
    "WAITING_WSS": "Проверьте подключение к Endpoint Platform и состояние службы EndpointAgent.",
    "WAITING_CONTEXT": "Сервер ожидает сведения об устройстве. Проверьте подключение агента.",
    "UNTRUSTED_INSTALLATION_DIRECTORY": "Попросите администратора разместить проверенный комплект в каталоге, доступном только для чтения обычным пользователям.",
    "VERIFIED_KIT_REQUIRED": "Нужны оба подписанных RPM, установщик и открытый ключ из одного комплекта.",
}
SUCCESS_STATUSES = {"COMPLETED", "UPDATED", "REPAIRED", "ALREADY_INSTALLED", "UNINSTALLED"}
ATTENTION_STATUSES = {
    "REBOOT_REQUIRED", "WAITING_APPROVAL", "REVIEW_REQUIRED", "PENDING",
    "REGISTRATION_PENDING", "AUTHORIZATION_CANCELLED", "UPDATE_IN_PROGRESS", "ROLLED_BACK",
    "OBSERVER_CLEANUP_INCOMPLETE", "SUPPORT_CLEANUP_INCOMPLETE",
}


def progress_line(event):
    timestamp = datetime.now().strftime("%H:%M:%S")
    text = f"{timestamp}  {STAGE_LABELS[event.stage]} · {event.status}"
    if event.code is not None:
        text += f" · код {event.code}"
    if event.detail:
        text += f" · {event.detail}"
    return text
