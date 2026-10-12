package i18n

const acquireLongRU = `Снимает то, что эксперт уже может читать. Логическая копия файлов — fetchy send.
Эта команда — физический образ, живой triage или (Linux) экспериментальная память.

Профили
  full-disk   Сырой образ --disk (по умолчанию). --disk обязателен.
  triage      Живые артефакты (ульи, журналы, история) в tar.gz. --disk не нужен.
              В Windows VSS копирует заблокированные ульи реестра.
  memory      Только Linux: /proc/kcore или /dev/mem. Экспериментально.
              Windows и macOS отвергают профиль (нужен подписанный драйвер).
  all         Память если Linux, затем triage, затем диск. Вне Linux память
              пропускается, не подделывается.

Назначение
  --output PATH   Локальный файл. Для all: PATH — образ диска; triage —
                  PATH с .triage.tar.gz, память — .memory.raw.
  --to HOST       Тот же путь v2, что fetchy send. Удалённый диск всегда raw.
                  --format только локально (raw, split, e01, aff4).

--list-disks печатает устройства и выходит; ключ не нужен.
--disk должен быть из этого списка. Linux /dev/sda; Windows \\\\.\\PhysicalDrive0.

--case пишется в отчёт и, при удалённом acquire, в манифест, чтобы приёмник
клал файлы в <output>/<case>/. Имя диска: disk-image-<case>.raw (или disk-image.raw).

Шифрование обнаруживается (BitLocker / FileVault / LUKS) и пишется в отчёт.
Fetchy тома не расшифровывает.

SIGINT / SIGTERM останавливают чтение и по возможности пишут отчёт.

Простой-сон удерживается на время запуска (как send). --allow-sleep отключает.
--list-disks сон не удерживает.

См. также
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const acquireLongDE = `Erfasst, was der Prüfer schon lesen kann. Logische Dateikopie ist fetchy send.
Dieser Befehl ist physikalisches Image, Live-Triage oder (Linux) experimenteller Speicher.

Profile
  full-disk   Rohabbild von --disk (Standard). --disk ist Pflicht.
  triage      Live-Artefakte (Hives, Logs, Verlauf) in tar.gz. --disk nicht nötig.
              Unter Windows kopiert VSS gesperrte Registry-Hives.
  memory      Nur Linux: /proc/kcore oder /dev/mem. Experimentell.
              Windows/macOS lehnen das Profil ab.
  all         Speicher falls Linux, dann Triage, dann Platte. Sonst wird Speicher
              übersprungen, nicht vorgetäuscht.

Ziel
  --output PATH   Lokale Datei. Bei all: PATH ist das Plattenimage.
  --to HOST       Derselbe v2-Pfad wie fetchy send. Entfernte Platte immer raw.
                  --format nur lokal (raw, split, e01, aff4).

--list-disks listet Geräte und beendet; kein Schlüssel nötig.
--disk muss aus dieser Liste stammen.

--case steht im Bericht und bei Remote-Acquire auf dem Manifest, damit der
Empfänger unter <output>/<case>/ speichert.

Verschlüsselung (BitLocker / FileVault / LUKS) wird erkannt und protokolliert.
Fetchy entsperrt Volumes nicht.

SIGINT / SIGTERM stoppen den Read und schreiben wenn möglich einen Bericht.

Leerlauf-Schlaf wird für den Lauf gehalten (wie send). --allow-sleep schaltet
das aus. --list-disks hält keinen Schlaf.

Siehe auch
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const acquireLongFR = `Collecte ce que l’examinateur peut déjà lire. La copie logique de fichiers est
fetchy send. Cette commande est l’image physique, le triage live ou (Linux)
la mémoire expérimentale.

Profils
  full-disk   Image brute de --disk (défaut). --disk obligatoire.
  triage      Artefacts live (ruches, journaux, historique) en tar.gz.
  memory      Linux seulement : /proc/kcore ou /dev/mem. Expérimental.
  all         Mémoire si Linux, puis triage, puis disque. Hors Linux la mémoire
              est ignorée, pas simulée.

Destination
  --output PATH   Fichier local.
  --to HOST       Même chemin v2 que fetchy send. Disque distant toujours raw.

--list-disks liste les périphériques et quitte ; pas de clé.
--disk doit venir de cette liste.

--case est sur le rapport et, en acquire distant, sur le manifeste.

Le chiffrement (BitLocker / FileVault / LUKS) est détecté. Fetchy ne déverrouille pas.

SIGINT / SIGTERM arrêtent la lecture et écrivent un rapport si possible.

La veille est empêchée pendant la course (comme send). --allow-sleep désactive.
--list-disks n’empêche pas la veille.

Voir aussi
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const acquireLongES = `Recoge lo que el perito ya puede leer. La copia lógica de archivos es
fetchy send. Este comando es imagen física, triage en vivo o (Linux)
memoria experimental.

Perfiles
  full-disk   Imagen cruda de --disk (predeterminado). --disk obligatorio.
  triage      Artefactos en vivo en tar.gz. --disk no hace falta.
  memory      Solo Linux: /proc/kcore o /dev/mem. Experimental.
  all         Memoria si Linux, luego triage, luego disco.

Destino
  --output PATH   Archivo local.
  --to HOST       El mismo camino v2 que fetchy send.

--list-disks lista dispositivos y sale; no requiere clave.
--disk debe estar en esa lista.

--case va en el informe y, en acquire remoto, en el manifiesto.

El cifrado (BitLocker / FileVault / LUKS) se detecta. Fetchy no desbloquea volúmenes.

SIGINT / SIGTERM detienen la lectura y escriben un informe si pueden.

La suspensión se impide durante la ejecución (como send). --allow-sleep lo apaga.
--list-disks no impide la suspensión.

Véase también
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const acquireLongZH = `采集检查员已经能读到的内容。文件的逻辑复制是 fetchy send。
本命令是物理镜像、现场 triage，或（Linux）实验性内存。

配置
  full-disk   --disk 的原始镜像（默认）。必须有 --disk。
  triage      现场产物打成 tar.gz。不需要 --disk。
  memory      仅 Linux：/proc/kcore 或 /dev/mem。实验性。
  all         Linux 则先内存，再 triage，再全盘。其他系统跳过内存。

目标
  --output PATH   本地文件。
  --to HOST       与 fetchy send 相同的 v2 路径。远程磁盘始终 raw。

--list-disks 列出设备后退出；不需要密钥。
--disk 必须来自该列表。

--case 写入报告，远程 acquire 时写入清单。

检测到加密（BitLocker / FileVault / LUKS）并记入报告。Fetchy 不解锁卷。

SIGINT / SIGTERM 停止读取并尽量写报告。

运行期间阻止空闲睡眠（与 send 相同）。--allow-sleep 关闭。
--list-disks 不阻止睡眠。

另见
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const acquireLongPT = `Coleta o que o perito já pode ler. Cópia lógica de arquivos é fetchy send.
Este comando é imagem física, triage ao vivo ou (Linux) memória experimental.

Perfis
  full-disk   Imagem crua de --disk (padrão). --disk obrigatório.
  triage      Artefatos ao vivo em tar.gz. --disk não é preciso.
  memory      Só Linux: /proc/kcore ou /dev/mem. Experimental.
  all         Memória se Linux, depois triage, depois disco.

Destino
  --output PATH   Arquivo local.
  --to HOST       O mesmo caminho v2 que fetchy send.

--list-disks lista dispositivos e sai; sem chave.
--disk deve vir dessa lista.

--case vai no relatório e, em acquire remoto, no manifesto.

Cifra (BitLocker / FileVault / LUKS) é detectada. Fetchy não destrava volumes.

SIGINT / SIGTERM param a leitura e gravam um relatório se possível.

A suspensão ociosa é impedida durante a execução (como send). --allow-sleep desliga.
--list-disks não impede suspensão.

Ver também
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const acquireLongJA = `検査官が既に読めるものを集めます。ファイルの論理コピーは fetchy send です。
このコマンドは物理イメージ、ライブ triage、または（Linux）実験的メモリです。

プロファイル
  full-disk   --disk の raw イメージ（既定）。--disk 必須。
  triage      ライブ成果を tar.gz に。--disk 不要。
  memory      Linux のみ。実験的。
  all         Linux ならメモリ、その後 triage、全ディスク。

宛先
  --output PATH   ローカルファイル。
  --to HOST       fetchy send と同じ v2 経路。

--list-disks はデバイスを出して終了。キー不要。
--disk はその一覧のパスでなければならない。

--case は報告に、リモート acquire ではマニフェストに書かれます。

暗号化（BitLocker / FileVault / LUKS）は検出されます。Fetchy はボリュームを解除しません。

SIGINT / SIGTERM は読み取りを止め、可能なら報告を書きます。

実行中はアイドルスリープを抑止します（send と同じ）。--allow-sleep でオフ。
--list-disks はスリープを抑えません。

関連
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const acquireLongKO = `검사관이 이미 읽을 수 있는 것을 수집합니다. 파일의 논리 복사는 fetchy send입니다.
이 명령은 물리 이미지, 라이브 triage, 또는 (Linux) 실험적 메모리입니다.

프로필
  full-disk   --disk 의 raw 이미지(기본). --disk 필수.
  triage      라이브 산출물을 tar.gz로. --disk 불필요.
  memory      Linux만. 실험적.
  all         Linux면 메모리, 그다음 triage, 전체 디스크.

대상
  --output PATH   로컬 파일.
  --to HOST       fetchy send와 같은 v2 경로.

--list-disks는 장치를 나열하고 종료합니다. 키 불필요.
--disk는 그 목록의 경로여야 합니다.

--case는 보고서에, 원격 acquire에서는 매니페스트에 기록됩니다.

암호화(BitLocker / FileVault / LUKS)는 탐지됩니다. Fetchy는 볼륨을 잠금 해제하지 않습니다.

SIGINT / SIGTERM은 읽기를 멈추고 가능하면 보고서를 씁니다.

실행 중 유휴 절전을 막습니다(send와 같음). --allow-sleep로 끔.
--list-disks는 절전을 막지 않습니다.

참고
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const acquireLongIT = `Raccoglie ciò che il perito può già leggere. La copia logica dei file è
fetchy send. Questo comando è immagine fisica, triage live o (Linux)
memoria sperimentale.

Profili
  full-disk   Immagine raw di --disk (predefinito). --disk obbligatorio.
  triage      Artefatti live in tar.gz. --disk non serve.
  memory      Solo Linux. Sperimentale.
  all         Memoria se Linux, poi triage, poi disco.

Destinazione
  --output PATH   File locale.
  --to HOST       Stesso percorso v2 di fetchy send.

--list-disks elenca i dispositivi ed esce; nessuna chiave.
--disk deve essere in quell’elenco.

--case va nel report e, in acquire remoto, nel manifesto.

La cifratura (BitLocker / FileVault / LUKS) è rilevata. Fetchy non sblocca i volumi.

SIGINT / SIGTERM fermano la lettura e scrivono un report se possibile.

Lo sleep idle è bloccato per la corsa (come send). --allow-sleep lo spegne.
--list-disks non blocca lo sleep.

Vedi anche
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`
