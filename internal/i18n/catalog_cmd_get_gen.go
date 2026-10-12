package i18n

const getLongRU = `Скачать файл из шкафа Fetchy (receive --depot) по тому же TLS-пути, что send.
Полевая машина всегда инициирует соединение, поэтому это работает через
fetchy redirect и Cloudflare Spectrum.

  --from HOST      Как send --to (host или host:port).
  --list           Печатает пути шкафа (d/f, размер, путь). Без скачивания.
  --output DIR     Куда писать файл (по умолчанию .).
  --key-file, --key-id   Как у send.

--depot на receive — дерево только для чтения. get не пишет в шкаф.
Пути не могут выйти из этого корня.

Простой-сон удерживается на время запуска (как send). --allow-sleep отключает.

См. также
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const getLongDE = `Datei aus einem Fetchy-Schließfach (receive --depot) über denselben TLS-Pfad
wie send holen. Die Feldmaschine wählt immer aus, daher geht das durch
fetchy redirect und Cloudflare Spectrum.

  --from HOST      Wie send --to (host oder host:port).
  --list           Schließfachpfade drucken. Kein Download.
  --output DIR     Wohin schreiben (Standard .).
  --key-file, --key-id   Wie send.

--depot auf receive ist nur lesbar. get schreibt nicht ins Schließfach.

Leerlauf-Schlaf wird für den Lauf gehalten (wie send). --allow-sleep schaltet aus.

Siehe auch
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const getLongFR = `Télécharger un fichier d’un casier Fetchy (receive --depot) sur le même
chemin TLS que send. La machine de terrain compose toujours, donc cela
passe par fetchy redirect et Cloudflare Spectrum.

  --from HOST      Comme send --to (host ou host:port).
  --list           Lister les chemins du casier. Pas de téléchargement.
  --output DIR     Où écrire (défaut .).
  --key-file, --key-id   Comme send.

--depot sur receive est en lecture seule. get n’écrit pas dans le casier.

La veille est empêchée pendant la course (comme send). --allow-sleep désactive.

Voir aussi
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const getLongES = `Traer un archivo de un casillero Fetchy (receive --depot) por el mismo
camino TLS que send. El equipo de campo siempre marca, así que funciona
con fetchy redirect y Cloudflare Spectrum.

  --from HOST      Como send --to (host o host:port).
  --list           Listar rutas del casillero. Sin descarga.
  --output DIR     Dónde escribir (por defecto .).
  --key-file, --key-id   Como send.

--depot en receive es de solo lectura. get no escribe en el casillero.

La suspensión se impide durante la ejecución (como send). --allow-sleep lo apaga.

Véase también
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const getLongZH = `从 Fetchy 工具柜（receive --depot）拉取文件，TLS 路径与 send 相同。
现场机器始终主动拨出，因此可通过 fetchy redirect 和 Cloudflare Spectrum。

  --from HOST      与 send --to 相同（host 或 host:port）。
  --list           列出柜内路径。不下载。
  --output DIR     写入位置（默认 .）。
  --key-file, --key-id   与 send 相同。

receive 上的 --depot 只读。get 不能写入工具柜。

运行期间阻止空闲睡眠（与 send 相同）。--allow-sleep 关闭。

另见
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const getLongPT = `Baixar um arquivo de um armário Fetchy (receive --depot) pelo mesmo
caminho TLS que send. A máquina de campo sempre disca, então funciona
por fetchy redirect e Cloudflare Spectrum.

  --from HOST      Como send --to (host ou host:port).
  --list           Listar caminhos do armário. Sem download.
  --output DIR     Onde gravar (padrão .).
  --key-file, --key-id   Como send.

--depot no receive é só leitura. get não grava no armário.

A suspensão ociosa é impedida (como send). --allow-sleep desliga.

Ver também
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const getLongJA = `Fetchy ロッカー（receive --depot）から、send と同じ TLS 経路でファイルを取得します。
現場機は常に外向きに接続するため、fetchy redirect と Cloudflare Spectrum を通れます。

  --from HOST      send --to と同じ（host または host:port）。
  --list           ロッカーのパスを表示。ダウンロードなし。
  --output DIR     書き込み先（既定 .）。
  --key-file, --key-id   send と同じ。

receive の --depot は読み取り専用です。get はロッカーに書きません。

実行中はアイドルスリープを抑止します（send と同じ）。--allow-sleep でオフ。

関連
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const getLongKO = `Fetchy 보관함(receive --depot)에서 send와 같은 TLS 경로로 파일을 가져옵니다.
현장 상자는 항상 밖으로 연결하므로 fetchy redirect와 Cloudflare Spectrum을 통과합니다.

  --from HOST      send --to와 같음 (host 또는 host:port).
  --list           보관함 경로 출력. 다운로드 없음.
  --output DIR     쓸 위치 (기본 .).
  --key-file, --key-id   send와 같음.

receive의 --depot은 읽기 전용입니다. get은 보관함에 쓰지 않습니다.

실행 중 유휴 절전을 막습니다(send와 같음). --allow-sleep로 끔.

참고
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const getLongIT = `Prelevare un file da un locker Fetchy (receive --depot) sullo stesso
percorso TLS di send. Il box sul campo chiama sempre, quindi funziona
attraverso fetchy redirect e Cloudflare Spectrum.

  --from HOST      Come send --to (host o host:port).
  --list           Elenca i percorsi del locker. Nessun download.
  --output DIR     Dove scrivere (predefinito .).
  --key-file, --key-id   Come send.

--depot su receive è in sola lettura. get non scrive nel locker.

Lo sleep idle è bloccato per la corsa (come send). --allow-sleep lo spegne.

Vedi anche
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const generateLongRU = `Собрать автономный агент Fetchy с адресом коллектора, PSK и необязательной
меткой дела внутри. Пользователь на месте запускает двоичный файл без флагов
(двойной щелчок в Windows). Он находит диски, снимает по --profile и шлёт
на --server.

--server — host или host:port (как send --to). Только хост открывает HTTPS
на :443. Агент пишет этот внешний хост, никогда адрес бэкенда.

Три режима сборки
  По умолчанию         Компиляция Go на этой машине.
  --build-template     Заготовка для позднего --patch.
  --patch FILE         Проставить конфиг в шаблон (Go не нужен).

--key / --key-file — тот же PSK, что у receive. --case встраивается и идёт
по проводам, чтобы коллектор писал в <output>/<case>/.

Профили: full-disk, triage, memory (экспериментально, Linux), all.
  На Windows/macOS --profile memory отвергается. --profile all — triage +
  диск (память пропускается, не подделывается).
Режимы: auto, interactive, headless.

Пропущенные --connections / --piece-size / --block-size — как у send
(4 / 4 МиБ / 256 КиБ). Keepalive агента 120 с.

Агент удерживает простой-сон ОС до выхода (как send). У сгенерированного
двоичного файла нет --allow-sleep.

См. также
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`

const generateLongDE = `Eigenständigen Fetchy-Agenten mit Kollektoradresse, PSK und optionalem
Fall-Tag einbauen. Der Nutzer vor Ort startet die Datei ohne Flags
(Doppelklick unter Windows). Sie findet Platten, erfasst laut --profile
und sendet an --server.

--server ist host oder host:port (wie send --to). Nur-Host öffnet HTTPS
auf :443. Der Agent protokolliert diesen Front-Host, nie eine Backend-Adresse.

Drei Build-Modi
  Standard             Mit Go auf dieser Maschine kompilieren.
  --build-template     Platzhalter für späteres --patch.
  --patch FILE         Konfig in ein Template stempeln (kein Go).

--key / --key-file sind derselbe PSK wie receive. --case wird eingebettet.

Profile: full-disk, triage, memory (Linux experimentell), all.
Modi: auto, interactive, headless.

Weggelassene --connections / --piece-size / --block-size wie send
(4 / 4 MiB / 256 KiB). Agent-Keepalive 120s.

Der Agent hält OS-Leerlaufschlaf bis zum Ende (wie send). Die erzeugte
Binärdatei hat kein --allow-sleep.

Siehe auch
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`

const generateLongFR = `Construire un agent Fetchy autonome avec l’adresse du collecteur, le PSK et
un --case optionnel. L’utilisateur sur site lance le binaire sans drapeaux
(double-clic sous Windows). Il découvre les disques, acquiert selon --profile
et envoie vers --server.

--server est host ou host:port (comme send --to). Host seul ouvre HTTPS :443.
L’agent n’écrit que cet hôte de façade.

Trois modes de build
  Défaut               Compiler avec Go sur cette machine.
  --build-template     Binaire placeholder pour --patch.
  --patch FILE         Tamponner la config (pas de Go).

--key / --key-file sont le même PSK que receive. --case est embarqué.

Profils : full-disk, triage, memory (Linux expérimental), all.
Modes : auto, interactive, headless.

--connections / --piece-size / --block-size omis = défauts send.
Keepalive agent 120 s.

L’agent empêche la veille jusqu’à la fin (comme send). Le binaire généré
n’a pas --allow-sleep.

Voir aussi
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`

const generateLongES = `Construir un agente Fetchy autónomo con la dirección del colector, el PSK y
un --case opcional. El usuario in situ ejecuta el binario sin flags
(doble clic en Windows). Descubre discos, adquiere según --profile y envía
a --server.

--server es host o host:port (como send --to). Solo host abre HTTPS en :443.
El agente registra ese host de frente, nunca un backend.

Tres modos de build
  Predeterminado       Compilar con Go en esta máquina.
  --build-template     Binario de plantilla para --patch.
  --patch FILE         Estampar la config (sin Go).

--key / --key-file son el mismo PSK que receive. --case va embebido.

Perfiles: full-disk, triage, memory (Linux experimental), all.
Modos: auto, interactive, headless.

--connections / --piece-size / --block-size omitidos = valores de send.
Keepalive del agente 120 s.

El agente impide la suspensión hasta salir (como send). El binario generado
no tiene --allow-sleep.

Véase también
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`

const generateLongZH = `构建独立 Fetchy 代理，内嵌采集端地址、PSK 和可选案件标签。现场用户不带标志运行
（Windows 上双击）。它发现磁盘、按 --profile 采集并发送到 --server。

--server 是 host 或 host:port（与 send --to 相同）。仅主机名时在 :443 打开 HTTPS。
代理只记录该前端主机，从不记录后端地址。

三种构建模式
  默认                 在本机用 Go 编译。
  --build-template     供稍后 --patch 的占位二进制。
  --patch FILE         把配置打进模板（不需要 Go）。

--key / --key-file 与 receive 的 PSK 相同。--case 被嵌入并上线。

配置：full-disk、triage、memory（Linux 实验）、all。
模式：auto、interactive、headless。

省略的 --connections / --piece-size / --block-size 使用 send 默认值。
代理 keepalive 120 秒。

代理在退出前阻止空闲睡眠（与 send 相同）。生成的二进制没有 --allow-sleep。

另见
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`

const generateLongPT = `Gerar um agente Fetchy autônomo com endereço do coletor, PSK e --case
opcional. O usuário no campo roda o binário sem flags (duplo clique no
Windows). Descobre discos, adquire conforme --profile e envia a --server.

--server é host ou host:port (como send --to). Só host abre HTTPS em :443.
O agente registra esse host da frente, nunca um backend.

Três modos de build
  Padrão               Compilar com Go nesta máquina.
  --build-template     Binário placeholder para --patch.
  --patch FILE         Carimbar a config (sem Go).

--key / --key-file são o mesmo PSK que receive. --case é embutido.

Perfis: full-disk, triage, memory (Linux experimental), all.
Modos: auto, interactive, headless.

--connections / --piece-size / --block-size omitidos = padrões do send.
Keepalive do agente 120 s.

O agente impede a suspensão ociosa até sair (como send). O binário gerado
não tem --allow-sleep.

Ver também
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`

const generateLongJA = `コレクタ住所、PSK、任意の案件タグを埋め込んだスタンドアロン Fetchy エージェントを
作ります。現場の利用者はフラグなしで実行します（Windows ではダブルクリック）。
ディスクを見つけ、--profile に従い取得し、--server へ送ります。

--server は host または host:port（send --to と同じ）。ホストのみなら :443 で HTTPS。
エージェントはそのフロントホストだけを記録し、バックエンドは出しません。

3 つのビルドモード
  既定                 このマシンで Go コンパイル。
  --build-template     後の --patch 用プレースホルダ。
  --patch FILE         テンプレートに設定を刻印（Go 不要）。

--key / --key-file は receive と同じ PSK。--case は埋め込まれます。

プロファイル: full-disk, triage, memory（Linux 実験）, all。
モード: auto, interactive, headless。

省略した --connections / --piece-size / --block-size は send の既定。
エージェント keepalive は 120 秒。

エージェントは終了までアイドルスリープを抑止します（send と同じ）。
生成バイナリに --allow-sleep はありません。

関連
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`

const generateLongKO = `수집기 주소, PSK, 선택 --case 가 들어간 독립 Fetchy 에이전트를 만듭니다.
현장 사용자는 플래그 없이 실행합니다(Windows에서 더블클릭). 디스크를 찾고
--profile 대로 수집해 --server 로 보냅니다.

--server 는 host 또는 host:port (send --to와 같음). 호스트만이면 :443에서 HTTPS.
에이전트는 그 프론트 호스트만 기록하고 백엔드는 적지 않습니다.

세 가지 빌드 모드
  기본                 이 머신에서 Go 컴파일.
  --build-template     나중 --patch 용 자리 표시 바이너리.
  --patch FILE         템플릿에 설정 각인 (Go 불필요).

--key / --key-file 은 receive와 같은 PSK. --case 가 내장됩니다.

프로필: full-disk, triage, memory(Linux 실험), all.
모드: auto, interactive, headless.

생략한 --connections / --piece-size / --block-size 는 send 기본값.
에이전트 keepalive 120초.

에이전트는 종료까지 유휴 절전을 막습니다(send와 같음).
생성된 바이너리에는 --allow-sleep 가 없습니다.

참고
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`

const generateLongIT = `Costruire un agente Fetchy autonomo con indirizzo del collettore, PSK e
--case opzionale. L’utente sul campo esegue il binario senza flag
(doppio clic su Windows). Trova i dischi, acquisisce secondo --profile e
invia a --server.

--server è host o host:port (come send --to). Solo host apre HTTPS su :443.
L’agente registra quell’host di fronte, mai un backend.

Tre modi di build
  Predefinito          Compilare con Go su questa macchina.
  --build-template     Binario segnaposto per --patch.
  --patch FILE         Timbrare la config (niente Go).

--key / --key-file sono lo stesso PSK di receive. --case è incorporato.

Profili: full-disk, triage, memory (Linux sperimentale), all.
Modi: auto, interactive, headless.

--connections / --piece-size / --block-size omessi = default di send.
Keepalive dell’agente 120 s.

L’agente blocca lo sleep idle fino all’uscita (come send). Il binario
generato non ha --allow-sleep.

Vedi anche
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`
