package i18n

const sendLongRU = `Отправить файл или каталог приёмнику Fetchy (протокол v2).

Аргумент — файл или каталог. Каталоги обходятся; относительные пути
сохраняются на приёмнике. Повторите ту же команду, чтобы продолжить:
приёмник восстанавливает битовое поле have по хэшам кусков на диске
и отправляются только недостающие куски.

Адрес
  --to host          HTTPS-управление на host:443, затем выбор пути
                     (tcp/443, tcp/80, quic/443 или https-mux). Если :443
                     недоступен — это ошибка; другие порты не пробуются.
  --to host:port     Только этот TCP-порт (без pathfind).

Аутентификация
  PSK должен совпадать с приёмником. Предпочитайте --key-file. --key
  предупреждает, потому что секрет виден в ps. BH_PSK читается, если
  оба флага пусты. Файл ключа берётся как есть (конечный перевод строки
  снимается). Вывод genkey годится. Минимум 16 байт.
  --key-id ID  Имя арендатора SNI для коллектора --key-dir. По умолчанию
               имя --key-file без .key (acme.key → acme). Не указывайте
               для одноключевых коллекторов 1.2.x.
  Коллега выдаёт копию файла .key клиента (те же байты, что на коллекторе).
  См. docs/HOWTO-keys.md.
  --slot ID  Слот коллектора на реле Fetchy (не нужен, если коллектор один).
             Не пароль. См. docs/HOWTO-relay.md.
  --relay-fallback HOST  Запасное реле того же коллектора; пробуется по порядку,
             если --to недоступен (можно повторять).

Метка дела
  --case TAG   Необязательно. Буквы, цифры, дефис, подчёркивание; до 128.
               Пишется в манифест. Приёмник кладёт передачу в
               <output>/<TAG>/ (и состояние продолжения там же). Тот же
               --case для продолжения. Без --case файлы идут в --output.
               --case не учётные данные; кто знает PSK, может выбрать любой тег.

Плоскость данных
  --connections N    Параллельные TLS-потоки (по умолчанию 4, 1–16).
  --piece-size MiB   Степень двойки, 1–16 (по умолчанию 4 МиБ).
  --block-size KiB   Степень двойки, 16–1024, не больше куска
                     (по умолчанию 256 КиБ).
  --keepalive SEC    Пустая запись после тишины (по умолчанию 120;
                     0 отключает).
  --digest LIST      Хэш всего файла после передачи: sha256, sha3-256
                     или оба через запятую. Печатается с обеих сторон.
  --log PATH         JSON-запись передачи в конце (пользователь, хост,
                     UTC старт/конец, путь, дело, назначение, id, хэши).
                     Каталог PATH даёт файл с меткой времени. PSK не пишется.
  --exclude GLOB     Только каталог. Повторяемый. Пропуск имён или glob
                     (*.tmp, .git, logs). Кавычки в оболочке. Не действует,
                     пока не передадите флаг.
  --chunk-size       Удалён. Используйте --piece-size и --block-size.
  --rate-limit RATE  Предел для всех соединений вместе, байт/с, двоичные
                     единицы (512KB, 10MB; минимум 16KB). Только отправитель.
  --compress lz4     LZ4 по блокам, только где выгодно. По умолчанию выкл.
                     Хеши считаются по исходным байтам. Старый приёмник
                     получает обычные блоки, выводится заметка.
  --skip-zero        Нулевые блоки идут коротким заголовком; приёмник
                     записывает нули. По умолчанию выкл.

Продолжение
  Любой обрыв (Ctrl-C, простой, NAT, путь) одинаков: байты назначения и
  <output>/.fetchy-state/ остаются. Повторите ту же send (тот же путь,
  --to, --case). Приёмник ключует продолжение файлами, не UUID передачи,
  и подтверждает уже имеющиеся куски. Потеря пути в середине — до 8
  переподключений без повторного запуска.

  --persist держит send при обрывах провайдера: повтор с паузой 2 с … 2 мин,
  пока все куски не будут have, или Ctrl-C. Неверный ключ и ошибки диска
  назначения всё равно завершают процесс.

  При продолжении отправитель делает seek за уже имеющийся префикс и
  шлёт только недостающие куски. --digest не перечитывает этот префикс;
  назначение хэшируется, когда передача завершена. Если источник нельзя
  seek, остаётся последовательное Resume scan.

Сигналы
  SIGINT / SIGTERM отменяют send. Частичное состояние назначения хранится.

Простой-сон
  send удерживает простой-сон ОС до выхода (Windows, macOS, Linux).
  Экран может гаснуть. Закрытие крышки или Сон всё равно спят машину.
  --allow-sleep отключает удержание.

См. также
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`

const sendLongDE = `Datei oder Verzeichnis an einen Fetchy-Empfänger senden (Protokoll v2).

Das Argument ist eine Datei oder ein Verzeichnis. Verzeichnisse werden
durchlaufen; relative Pfade bleiben auf dem Empfänger. Dieselbe Kommandozeile
erneut ausführen zum Fortsetzen: Der Empfänger rekonstruiert ein Have-Bitfield
aus Stück-Hashes auf der Platte; nur fehlende Stücke werden gesendet.

Adresse
  --to host          HTTPS-Steuerung auf host:443, dann Pfadwahl
                     (tcp/443, tcp/80, quic/443 oder https-mux). :443 nicht
                     erreichbar ist fatal; andere Ports werden nicht versucht.
  --to host:port     Nur dieser TCP-Port (kein pathfind).

Authentifizierung
  Der PSK muss zum Empfänger passen. --key-file bevorzugen. --key warnt,
  weil das Geheimnis in ps sichtbar ist. BH_PSK gilt, wenn beide Flags leer
  sind. Schlüsseldatei unverändert (abschließendes Newline entfernt).
  genkey-Ausgabe ist gültig. Minimum 16 Bytes.
  --key-id ID  SNI-Mandant für --key-dir-Kollektor. Standard: Basename von
               --key-file ohne .key (acme.key → acme). Weglassen für
               1.2.x-Einzelkey-Kollektoren.
  Ein Kollege gibt eine Kopie der .key-Datei (gleiche Bytes wie am Kollektor).
  Siehe docs/HOWTO-keys.md.
  --slot ID  Kollektor-Slot am Fetchy-Relais (optional bei einem Kollektor).
             Kein Passwort. Siehe docs/HOWTO-relay.md.
  --relay-fallback HOST  Weiteres Relais desselben Kollektors, der Reihe nach
             versucht, wenn --to nicht erreichbar ist (wiederholbar).

Fall-Tag
  --case TAG   Optional. Buchstaben, Ziffern, Bindestrich, Unterstrich; max 128.
               Steht im Manifest. Empfänger legt unter <output>/<TAG>/ ab
               (und Fortsetzungszustand dort). Dasselbe --case zum Fortsetzen.
               Ohne --case landen Dateien in --output. --case ist kein
               Geheimnis; wer den PSK hat, kann jedes Tag wählen.

Datenebene
  --connections N    Parallele TLS-Streams (Standard 4, 1–16).
  --piece-size MiB   Zweierpotenz, 1–16 (Standard 4 MiB).
  --block-size KiB   Zweierpotenz, 16–1024, nicht größer als das Stück
                     (Standard 256 KiB).
  --keepalive SEC    Leerschreiben nach Stille (Standard 120; 0 aus).
  --digest LIST      Datei-Hash nach der Übertragung: sha256, sha3-256
                     oder beide, kommagetrennt. Beide Seiten drucken ihn.
  --log PATH         JSON-Übertragungsprotokoll am Ende. Verzeichnis PATH
                     ergibt eine zeitgestempelte Datei. PSK wird nicht geloggt.
  --exclude GLOB     Nur Verzeichnis. Wiederholbar. Namen oder Globs
                     überspringen. Wirkt nur mit Flag.
  --chunk-size       Entfernt. --piece-size und --block-size nutzen.
  --rate-limit RATE  Obergrenze für alle Verbindungen zusammen, Byte/s,
                     binäre Einheiten (512KB, 10MB; mindestens 16KB). Nur Sender.
  --compress lz4     LZ4 pro Block, nur wo es sich lohnt. Standard: aus.
                     Hashes über die Originalbytes. Ältere Empfänger
                     bekommen normale Blöcke, mit Hinweis.
  --skip-zero        Null-Blöcke als kurzer Header; der Empfänger
                     schreibt die Nullen. Standard: aus.

Fortsetzung
  Jeder Abbruch (Ctrl-C, Idle, NAT, Pfad) ist gleich: Zieldaten und
  <output>/.fetchy-state/ bleiben. Dieselbe send erneut (gleicher Pfad,
  --to, --case). Der Empfänger schlüsselt Fortsetzung nach Dateien, nicht
  nach Transfer-UUID, und bestätigt vorhandene Stücke. Pfadverlust
  zwischendrin: bis zu 8 Reconnects ohne erneuten Start.

  --persist hält send bei ISP-Ausfällen: neue Wählversuche mit Pause
  (2s … 2m), bis jedes Stück have ist, oder Strg-C. Falscher Schlüssel
  und Ziel-I/O beenden trotzdem.

  Beim Fortsetzen springt der Sender über das zusammenhängende Have-Präfix
  und sendet nur fehlende Stücke. --digest liest dieses Präfix nicht erneut;
  das Ziel wird gehasht, wenn die Übertragung fertig ist. Nicht seekbare
  Quellen scannen weiter sequenziell (Resume scan).

Signale
  SIGINT / SIGTERM brechen send ab. Teilzustand bleibt für Fortsetzung.

Leerlauf-Schlaf
  send hält OS-Leerlaufschlaf bis zum Ende (Windows, macOS, Linux).
  Der Bildschirm kann erlöschen. Deckel zu oder Schlaf fahren die Maschine
  trotzdem herunter. --allow-sleep schaltet das Halten aus.

Siehe auch
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`
