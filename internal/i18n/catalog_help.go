package i18n

import "golang.org/x/text/language"

// RootLongEN is the English root man page. CLI and catalogs must use this exact text.
const RootLongEN = `Fetchy moves large files and disk images over TLS 1.3 with a pre-shared key.
Transfers are piece/block based and resume from bytes already on disk.

A typical collector is one long-running receive on a public host. Senders
use that hostname (port 443) or pin host:port. Authentication is the PSK:
sender and receiver must present the same key. --case is a folder tag, not
a second password. One receive process can take many keys: receive --key-dir
DIR (*.key files) and send --key-id (or name the file acme.key). Files land
under <output>/<key-id>/[<case>/]. Single --key-file is unchanged.

Commands
  send             Push a file or directory to a receiver
  receive          Listen for incoming transfers
  acquire          Image a local disk to a file or a receiver
  generate-agent   Build a click-to-run collector agent with embedded config
  genkey           Create a PSK file
  verify           Check dest files against a saved manifest
  recover          NTFS MFT extract / carve / sector read
  get              Pull a file from a receive --depot locker
  redirect         Splice this host to a backend collector (no PSK)
  relay            Public rendezvous both NAT'd sides dial (no customer PSK)
  tokengen         Create a relay token file
  version          Print version, commit, and build time

Read a command's full reference with:
  fetchy <command> --help
  fetchy help <command>

Addressing
  --to host          HTTPS control on host:443, then pathfind (TCP / QUIC / mux)
  --to host:port     Pin one TCP path; skip pathfind
  The same rule applies to acquire --to and generate-agent --server.
  If a redirector, reverse-connect relay, or Cloudflare Spectrum sits
  in front, --to / --server is that public hostname only — never the
  collector IP. See docs/HOWTO-relay.md.

Keys
  --key-file PATH    Preferred. File contents are the PSK (one line).
  --key STRING       Visible in the process list; avoid on shared hosts.
  BH_PSK             Used only when neither --key nor --key-file is set.
  fetchy genkey      Writes 32 random bytes as base64 (or --hex). chmod 600.
  fetchy tokengen    Labeled relay token (not a PSK). Collector + relay only.

Exit status
  0   success
  1   flag, network, auth, or transfer error (message on stderr)

Language
  --lang / FETCHY_LANG / LANG select the UI (en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it). Flags, protocol, and forensic JSON stay English.
  Missing strings fall back to English.

Fetchy is built by osinfo.com and released under the Apache License 2.0
(LICENSE in the source tree). Free to use, study, and redistribute under
those terms.

See also
  docs/USAGE.md, LICENSE, https://osinfo.com`

func init() {
	register(language.Russian, map[string]string{RootLongEN: rootLongRU})
	register(language.German, map[string]string{RootLongEN: rootLongDE})
	register(language.French, map[string]string{RootLongEN: rootLongFR})
	register(language.Spanish, map[string]string{RootLongEN: rootLongES})
	register(language.SimplifiedChinese, map[string]string{RootLongEN: rootLongZH})
	register(language.MustParse("pt-BR"), map[string]string{RootLongEN: rootLongPT})
	register(language.Japanese, map[string]string{RootLongEN: rootLongJA})
	register(language.Korean, map[string]string{RootLongEN: rootLongKO})
	register(language.Italian, map[string]string{RootLongEN: rootLongIT})
}

const rootLongRU = `Fetchy передаёт большие файлы и образы дисков по TLS 1.3 с общим ключом (PSK).
Передачи идут кусками (piece/block) и продолжаются с байтов, уже лежащих на диске.

Обычный коллектор — один долгоживущий receive на публичном хосте. Отправители
берут это имя (порт 443) или явно указывают host:port. Аутентификация — PSK:
у отправителя и приёмника должен быть один ключ. --case — метка папки, не
второй пароль. Один процесс receive может держать много ключей: receive --key-dir
DIR (файлы *.key) и send --key-id (или файл acme.key). Файлы попадают в
<output>/<key-id>/[<case>/]. Одиночный --key-file не изменился.

Команды
  send             Отправить файл или каталог приёмнику
  receive          Слушать входящие передачи
  acquire          Снять образ локального диска в файл или на приёмник
  generate-agent   Собрать агент с встроенной конфигурацией
  genkey           Создать файл PSK
  verify           Сверить файлы с сохранённым манифестом
  recover          Извлечение NTFS MFT / carve / сектора
  get              Скачать файл из шкафа receive --depot
  redirect         Срастить этот хост с коллектором (без PSK)
  relay            Публичный рандеву для NAT с обеих сторон (без PSK клиента)
  tokengen         Создать файл relay-токена
  version          Показать версию, коммит и время сборки

Полная справка по команде:
  fetchy <command> --help
  fetchy help <command>

Адресация
  --to host          HTTPS-управление на host:443, затем pathfind (TCP / QUIC / mux)
  --to host:port     Только этот TCP-порт; pathfind не выполняется
  То же для acquire --to и generate-agent --server.
  Если впереди redirector или Cloudflare Spectrum, --to / --server —
  только имя фронта, никогда IP коллектора.

Ключи
  --key-file PATH    Предпочтительно. Содержимое файла — PSK (одна строка).
  --key STRING       Виден в списке процессов; не использовать на общих хостах.
  BH_PSK             Только если не заданы --key и --key-file.
  fetchy genkey      Пишет 32 случайных байта в base64 (или --hex). chmod 600.

Код выхода
  0   успех
  1   ошибка флага, сети, ключа или передачи (сообщение в stderr)

Язык
  --lang / FETCHY_LANG / LANG выбирают интерфейс (en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it). Флаги, протокол и судебный JSON остаются на английском.
  Нет перевода — английская строка.

Fetchy сделан osinfo.com и выпущен под Apache License 2.0
(файл LICENSE в исходниках). Можно использовать, изучать и распространять
на этих условиях.

См. также
  docs/USAGE.md, LICENSE, https://osinfo.com`

const rootLongDE = `Fetchy überträgt große Dateien und Disk-Images über TLS 1.3 mit einem Pre-Shared Key.
Übertragungen sind piece/block-basiert und setzen an den bereits auf Platte liegenden Bytes fort.

Ein typischer Kollektor ist ein langlebiges receive auf einem öffentlichen Host. Sender
nutzen diesen Hostnamen (Port 443) oder pinnen host:port. Authentifizierung ist der PSK:
Sender und Empfänger müssen denselben Schlüssel vorweisen. --case ist ein Ordner-Tag,
kein zweites Passwort. Ein receive-Prozess kann viele Schlüssel halten: receive --key-dir
DIR (*.key-Dateien) und send --key-id (oder Datei acme.key). Dateien landen unter
<output>/<key-id>/[<case>/]. Einzelnes --key-file ist unverändert.

Befehle
  send             Datei oder Verzeichnis an einen Empfänger senden
  receive          Auf eingehende Übertragungen warten
  acquire          Lokale Festplatte in Datei oder an Empfänger abbilden
  generate-agent   Agent mit eingebetteter Konfiguration bauen
  genkey           PSK-Datei erzeugen
  verify           Dateien gegen ein gespeichertes Manifest prüfen
  recover          NTFS-MFT extrahieren / carven / Sektoren
  get              Datei aus einem receive --depot-Fach holen
  redirect         Diesen Host an einen Kollektor spleißen (kein PSK)
  relay            Öffentliches Rendezvous bei NAT auf beiden Seiten (kein Kunden-PSK)
  tokengen         Relay-Token-Datei erzeugen
  version          Version, Commit und Build-Zeit anzeigen

Vollständige Referenz:
  fetchy <command> --help
  fetchy help <command>

Adressierung
  --to host          HTTPS-Steuerung auf host:443, dann pathfind (TCP / QUIC / mux)
  --to host:port     Nur dieser TCP-Port; kein pathfind
  Dasselbe für acquire --to und generate-agent --server.
  Sitzt ein Redirector oder Cloudflare Spectrum davor, ist --to / --server
  nur der Front-Hostname — nie die Kollektor-IP.

Schlüssel
  --key-file PATH    Bevorzugt. Dateiinhalt ist der PSK (eine Zeile).
  --key STRING       Sichtbar in der Prozessliste; nicht auf gemeinsam genutzten Hosts.
  BH_PSK             Nur wenn weder --key noch --key-file gesetzt ist.
  fetchy genkey      Schreibt 32 Zufallsbytes als base64 (oder --hex). chmod 600.

Exit-Status
  0   Erfolg
  1   Flag-, Netz-, Auth- oder Übertragungsfehler (Meldung auf stderr)

Sprache
  --lang / FETCHY_LANG / LANG wählen die UI (en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it). Flags, Protokoll und forensische JSON bleiben Englisch.
  Fehlende Zeichenketten fallen auf Englisch zurück.

Fetchy wird von osinfo.com gebaut und unter Apache License 2.0 veröffentlicht
(LICENSE im Quellbaum). Nutzung, Studium und Weitergabe unter diesen Bedingungen.

Siehe auch
  docs/USAGE.md, LICENSE, https://osinfo.com`

const rootLongFR = `Fetchy transfère de gros fichiers et des images disque en TLS 1.3 avec une clé prépartagée.
Les transferts sont en pieces/blocks et reprennent à partir des octets déjà sur disque.

Un collecteur typique est un receive de longue durée sur un hôte public. Les émetteurs
utilisent ce nom d’hôte (port 443) ou épinglent host:port. L’authentification est la PSK :
émetteur et récepteur doivent présenter la même clé. --case est une étiquette de dossier,
pas un second mot de passe. Un processus receive peut tenir plusieurs clés : receive --key-dir
DIR (fichiers *.key) et send --key-id (ou fichier acme.key). Les fichiers arrivent sous
<output>/<key-id>/[<case>/]. --key-file unique est inchangé.

Commandes
  send             Envoyer un fichier ou un répertoire à un récepteur
  receive          Écouter les transferts entrants
  acquire          Imager un disque local vers un fichier ou un récepteur
  generate-agent   Construire un agent avec configuration intégrée
  genkey           Créer un fichier PSK
  verify           Vérifier les fichiers contre un manifeste enregistré
  recover          Extraire MFT NTFS / carver / secteurs
  get              Tirer un fichier d’un casier receive --depot
  redirect         Relier cet hôte à un collecteur (sans PSK)
  relay            Rendez-vous public si les deux côtés sont en NAT (pas de PSK client)
  tokengen         Créer un fichier jeton relais
  version          Afficher version, commit et heure de compilation

Référence complète d’une commande :
  fetchy <command> --help
  fetchy help <command>

Adressage
  --to host          Contrôle HTTPS sur host:443, puis pathfind (TCP / QUIC / mux)
  --to host:port     Uniquement ce port TCP ; pas de pathfind
  Même règle pour acquire --to et generate-agent --server.
  Si un redirecteur ou Cloudflare Spectrum est devant, --to / --server
  est uniquement le nom de façade — jamais l’IP du collecteur.

Clés
  --key-file PATH    Préféré. Le contenu du fichier est la PSK (une ligne).
  --key STRING       Visible dans la liste des processus ; à éviter sur hôte partagé.
  BH_PSK             Seulement si ni --key ni --key-file ne sont définis.
  fetchy genkey      Écrit 32 octets aléatoires en base64 (ou --hex). chmod 600.

Code de sortie
  0   succès
  1   erreur d’option, réseau, auth ou transfert (message sur stderr)

Langue
  --lang / FETCHY_LANG / LANG choisissent l’UI (en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it). Les flags, le protocole et le JSON forensique restent en anglais.
  Chaîne manquante → anglais.

Fetchy est réalisé par osinfo.com et publié sous Apache License 2.0
(LICENSE dans les sources). Libre d’usage, d’étude et de redistribution.

Voir aussi
  docs/USAGE.md, LICENSE, https://osinfo.com`

const rootLongES = `Fetchy transfiere archivos grandes e imágenes de disco por TLS 1.3 con una clave precompartida.
Las transferencias son por pieces/blocks y reanudan desde los bytes ya en disco.

Un colector típico es un receive de larga duración en un host público. Los emisores
usan ese nombre (puerto 443) o fijan host:port. La autenticación es la PSK:
emisor y receptor deben presentar la misma clave. --case es una etiqueta de carpeta,
no una segunda contraseña. Un proceso receive puede tener muchas claves: receive --key-dir
DIR (archivos *.key) y send --key-id (o archivo acme.key). Los archivos llegan a
<output>/<key-id>/[<case>/]. Un solo --key-file no cambia.

Comandos
  send             Enviar un archivo o directorio a un receptor
  receive          Escuchar transferencias entrantes
  acquire          Crear imagen de un disco local a archivo o receptor
  generate-agent   Construir un agente con configuración integrada
  genkey           Crear un archivo PSK
  verify           Comprobar archivos contra un manifiesto guardado
  recover          Extraer MFT NTFS / tallar / sectores
  get              Descargar un archivo de un casillero receive --depot
  redirect         Empalmar este host a un colector (sin PSK)
  relay            Punto de encuentro público con NAT en ambos lados (sin PSK de cliente)
  tokengen         Crear un archivo de token de relay
  version          Mostrar versión, commit y hora de compilación

Referencia completa de un comando:
  fetchy <command> --help
  fetchy help <command>

Dirección
  --to host          Control HTTPS en host:443, luego pathfind (TCP / QUIC / mux)
  --to host:port     Solo ese puerto TCP; sin pathfind
  La misma regla para acquire --to y generate-agent --server.
  Si hay un redirector o Cloudflare Spectrum delante, --to / --server
  es solo el nombre del frente — nunca la IP del colector.

Claves
  --key-file PATH    Preferido. El contenido del archivo es la PSK (una línea).
  --key STRING       Visible en la lista de procesos; evítelo en hosts compartidos.
  BH_PSK             Solo si no hay --key ni --key-file.
  fetchy genkey      Escribe 32 bytes aleatorios en base64 (o --hex). chmod 600.

Estado de salida
  0   éxito
  1   error de opción, red, autenticación o transferencia (mensaje en stderr)

Idioma
  --lang / FETCHY_LANG / LANG eligen la UI (en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it). Flags, protocolo y JSON forense siguen en inglés.
  Si falta una cadena, se usa el inglés.

Fetchy lo construye osinfo.com y se publica bajo Apache License 2.0
(LICENSE en el árbol de fuentes). Libre para usar, estudiar y redistribuir.

Véase también
  docs/USAGE.md, LICENSE, https://osinfo.com`
