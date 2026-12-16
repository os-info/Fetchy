package i18n

const sendLongPT = `Enviar um arquivo ou diretório a um receptor Fetchy (protocolo v2).

O argumento é um arquivo ou um diretório. Diretórios são percorridos; caminhos
relativos são preservados. Execute de novo o mesmo comando para retomar: o
receptor reconstrói um bitfield have a partir dos hashes das peças no disco
e só as peças em falta são enviadas.

Endereço
  --to host          Controle HTTPS em host:443 e depois pathfind
                     (tcp/443, tcp/80, quic/443 ou https-mux). :443
                     inalcançável é fatal; outras portas não são tentadas.
  --to host:port     Só essa porta TCP (sem pathfind).

Autenticação
  O PSK deve coincidir. Prefira --key-file. --key avisa porque o segredo
  aparece no ps. BH_PSK se ambos os flags estão vazios. Arquivo de chave
  como está (newline final removida). Saída do genkey vale. Mínimo 16 bytes.
  --key-id ID  Inquilino SNI para coletor --key-dir. Padrão: nome de
               --key-file sem .key (acme.key → acme).
  Um colega entrega uma cópia do .key (mesmos bytes do coletor).
  Ver docs/HOWTO-keys.md.
  --slot ID  Slot do coletor num relé Fetchy. Não é senha. Ver docs/HOWTO-relay.md.
  --relay-fallback HOST  Outro relé do mesmo coletor, tentado em ordem se --to falhar (repetível).

Caso
  --case TAG   Opcional. Letras, dígitos, hífen, sublinhado; máx. 128.
               Vai no manifesto. O receptor guarda em <output>/<TAG>/.
               O mesmo --case para retomar. Sem --case, arquivos em --output.

Plano de dados
  --connections N    Fluxos TLS paralelos (padrão 4, 1–16).
  --piece-size MiB   Potência de dois, 1–16 (padrão 4 MiB).
  --block-size KiB   Potência de dois, 16–1024, ≤ peça (padrão 256 KiB).
  --keepalive SEC    Escrita vazia após silêncio (padrão 120; 0 desliga).
  --digest LIST      Hash do arquivo inteiro: sha256, sha3-256 ou ambos.
  --log PATH         Registro JSON no fim. Diretório PATH gera arquivo com data.
                     Não registra o PSK.
  --exclude GLOB     Só envio de diretório. Repetível.
  --chunk-size       Removido. Use --piece-size e --block-size.
  --rate-limit RATE  Limite para todas as conexões juntas, bytes/s,
                     unidades binárias (512KB, 10MB; mínimo 16KB). Só emissor.
  --compress lz4     LZ4 por bloco, só onde compensa. Desligado por padrão.
                     Hashes sobre os bytes originais. Receptor antigo
                     recebe blocos normais, com um aviso.
  --skip-zero        Blocos de zeros como cabeçalho curto; o receptor
                     grava os zeros. Desligado por padrão.

Retomada
  Qualquer queda (Ctrl-C, idle, NAT, caminho) é a mesma: bytes de destino e
  <output>/.fetchy-state/ ficam. Rode de novo o mesmo send (mesmo caminho,
  --to, --case). O receptor retoma pelos arquivos, não pelo UUID, e confirma
  peças já presentes. Perda de caminho: até 8 reconexões.

  --persist mantém o send em quedas de ISP: novas tentativas com espera
  (2s … 2m) até cada peça estar have, ou Ctrl-C. Chave errada e I/O do
  destino ainda encerram.

  Na retomada o remetente faz seek além do prefixo já presente e envia só
  peças em falta. --digest não relê esse prefixo; o destino é hasheado ao
  terminar. Fonte sem seek: Resume scan sequencial.

Sinais
  SIGINT / SIGTERM cancelam send. O estado parcial permanece.

Suspensão
  send impede a suspensão ociosa até sair (Windows, macOS, Linux).
  A tela pode apagar. Fechar a tampa ou Suspender ainda suspende a máquina.
  --allow-sleep desliga essa retenção.

Ver também
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`

const sendLongJA = `ファイルまたはディレクトリを Fetchy 受信側へ送信します（プロトコル v2）。

引数はファイルまたはディレクトリです。ディレクトリは走査され、相対パスは
受信側で保たれます。同じコマンドを再実行すると再開します。受信側はディスク上の
ピースハッシュから have ビットフィールドを再構築し、欠けたピースだけ送ります。

アドレス
  --to host          host:443 で HTTPS 制御の後 pathfind
                     （tcp/443、tcp/80、quic/443、または https-mux）。:443
                     に届かないと致命的で、他ポートは試しません。
  --to host:port     その TCP ポートのみ（pathfind なし）。

認証
  PSK は受信側と一致する必要があります。--key-file を推奨。--key は ps に秘密が
  見えるため警告します。両方空なら BH_PSK。キーファイルはそのまま（末尾改行を除去）。
  genkey の出力は有効。最小 16 バイト。
  --key-id ID  --key-dir コレクタの SNI テナント。既定は --key-file の
               .key を除いた名前（acme.key → acme）。
  同僚が顧客の .key のコピーを渡します（コレクタと同じバイト）。docs/HOWTO-keys.md。
  --slot ID  リレー上のコレクタスロット。パスワードではありません。docs/HOWTO-relay.md。
  --relay-fallback HOST  同じコレクタの予備リレー。--to に届かないとき順に試行（複数指定可）。

案件タグ
  --case TAG   任意。英数字、ハイフン、アンダースコア。最大 128。
               マニフェストに書かれます。受信側は <output>/<TAG>/ に置きます。
               再開も同じ --case。なしなら --output 直下。--case は秘密ではありません。

データ面
  --connections N    並列 TLS ストリーム（既定 4、1–16）。
  --piece-size MiB   2 の累乗、1–16（既定 4 MiB）。
  --block-size KiB   2 の累乗、16–1024、ピース以下（既定 256 KiB）。
  --keepalive SEC    無音後の空書き（既定 120；0 で無効）。
  --digest LIST      転送後のファイル全体ハッシュ：sha256、sha3-256、または両方。
  --log PATH         終了時の JSON 転送記録。ディレクトリ PATH は日時付きファイル。PSK は記録しません。
  --exclude GLOB     ディレクトリ送信のみ。繰り返し可。
  --chunk-size       削除済み。--piece-size と --block-size を使う。
  --rate-limit RATE  全データ接続の合計上限。バイト/秒、2 進単位（512KB、10MB、最小 16KB）。送信側のみ。
  --compress lz4     ブロック単位の LZ4。効果のあるブロックだけ。既定はオフ。ハッシュは元のバイトで計算。旧受信側には通常ブロックを送り、注記を表示。
  --skip-zero        全ゼロのブロックは短いヘッダーだけ。受信側がゼロを書き込む。既定はオフ。

再開
  切断（Ctrl-C、アイドル、NAT、パス）はどれも同じです。宛先バイトと
  <output>/.fetchy-state/ は残ります。同じ send を再実行（同じパス、--to、--case）。
  受信側は転送 UUID ではなくファイルで再開し、既存ピースを ACK します。パス喪失は最大 8 回再接続。

  --persist は ISP 切断中も send を維持します。2秒…2分の待ちで再ダイヤルし、
  全ピース have か Ctrl-C まで。誤った鍵と宛先 I/O は従来どおり終了します。

  再開時、送信側は既存プレフィックスを seek で飛ばし、欠けたピースだけ送ります。
  --digest はそのプレフィックスを再読しません。完了時に宛先をハッシュします。
  seek できないソースは従来どおり Resume scan します。

シグナル
  SIGINT / SIGTERM は send を取り消します。部分状態は再開用に残ります。

アイドルスリープ
  send は終了まで OS のアイドルスリープを抑止します（Windows、macOS、Linux）。
  画面は消えることがあります。蓋を閉じる／スリープはマシンを止めます。
  --allow-sleep で抑止をオフにします。

関連
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`

const sendLongKO = `파일 또는 디렉터리를 Fetchy 수신측으로 보냅니다(프로토콜 v2).

인수는 파일 또는 디렉터리입니다. 디렉터리는 순회되고 상대 경로는 수신측에 유지됩니다.
같은 명령을 다시 실행하면 재개됩니다. 수신측은 디스크의 피스 해시로 have 비트필드를
재구성하고 빠진 피스만 보냅니다.

주소
  --to host          host:443 HTTPS 제어 후 pathfind
                     (tcp/443, tcp/80, quic/443 또는 https-mux). :443에
                     닿지 않으면 치명적이며 다른 포트는 시도하지 않습니다.
  --to host:port     해당 TCP 포트만 (pathfind 없음).

인증
  PSK는 수신측과 같아야 합니다. --key-file 권장. --key는 ps에 비밀이 보이므로
  경고합니다. 둘 다 비면 BH_PSK. 키 파일은 그대로(끝 개행 제거). genkey 출력 사용 가능.
  최소 16바이트.
  --key-id ID  --key-dir 수집기의 SNI 테넌트. 기본은 --key-file에서 .key를 뺀 이름.
  동료가 고객 .key 사본을 줍니다(수집기와 같은 바이트). docs/HOWTO-keys.md.
  --slot ID  릴레이의 수집기 슬롯. 암호가 아닙니다. docs/HOWTO-relay.md.
  --relay-fallback HOST  같은 수집기의 예비 릴레이. --to에 연결할 수 없으면 순서대로 시도(반복 가능).

사건 태그
  --case TAG   선택. 영숫자, 하이픈, 밑줄. 최대 128.
               매니페스트에 기록. 수신측은 <output>/<TAG>/ 에 둡니다.
               재개도 같은 --case. 없으면 --output. --case는 비밀이 아닙니다.

데이터 면
  --connections N    병렬 TLS 스트림(기본 4, 1–16).
  --piece-size MiB   2의 거듭제곱, 1–16(기본 4 MiB).
  --block-size KiB   2의 거듭제곱, 16–1024, 피스 이하(기본 256 KiB).
  --keepalive SEC    침묵 후 빈 쓰기(기본 120; 0 끄기).
  --digest LIST      전송 후 전체 파일 해시: sha256, sha3-256 또는 둘 다.
  --log PATH         종료 시 JSON 전송 기록. 디렉터리 PATH는 타임스탬프 파일. PSK는 기록하지 않음.
  --exclude GLOB     디렉터리 전송만. 반복 가능.
  --chunk-size       제거됨. --piece-size와 --block-size 사용.
  --rate-limit RATE  모든 데이터 연결 합계 상한. 바이트/초, 2진 단위(512KB, 10MB, 최소 16KB). 송신 측만.
  --compress lz4     블록 단위 LZ4, 이득이 있는 블록에만. 기본값 꺼짐. 해시는 원본 바이트 기준. 구버전 수신 측은 일반 블록을 받고 안내가 출력됨.
  --skip-zero        모두 0인 블록은 짧은 헤더만 전송; 수신 측이 0을 기록. 기본값 꺼짐.

재개
  끊김(Ctrl-C, idle, NAT, 경로)은 모두 같습니다. 대상 바이트와
  <output>/.fetchy-state/ 는 남습니다. 같은 send를 다시 실행(같은 경로, --to, --case).
  수신측은 전송 UUID가 아니라 파일로 재개하고 있는 피스를 ACK합니다. 경로 손실 시 최대 8회 재연결.

  --persist 는 ISP 끊김에도 send를 유지합니다. 2초…2분 대기로 재연결하며
  모든 피스가 have이거나 Ctrl-C까지. 잘못된 키와 대상 I/O는 그대로 종료합니다.

  재개 시 송신측은 이미 있는 접두를 seek로 건너뛰고 빠진 피스만 보냅니다.
  --digest 는 그 접두를 다시 읽지 않습니다. 완료 후 대상을 해시합니다.
  seek 할 수 없으면 기존 Resume scan 입니다.

신호
  SIGINT / SIGTERM은 send를 취소합니다. 부분 상태는 재개용으로 남습니다.

유휴 절전
  send는 종료까지 OS 유휴 절전을 막습니다(Windows, macOS, Linux).
  화면은 꺼질 수 있습니다. 덮개를 닫거나 절전을 고르면 기기는 여전히 잠듭니다.
  --allow-sleep로 이 억제를 끕니다.

참고
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`

const sendLongIT = `Inviare un file o una directory a un ricevitore Fetchy (protocollo v2).

L’argomento è un file o una directory. Le directory vengono percorse; i
percorsi relativi restano. Rieseguire lo stesso comando per riprendere: il
ricevitore ricostruisce un bitfield have dagli hash dei pezzi su disco e
vengono inviati solo i pezzi mancanti.

Indirizzo
  --to host          Controllo HTTPS su host:443, poi pathfind
                     (tcp/443, tcp/80, quic/443 o https-mux). :443
                     irraggiungibile è fatale; altri porti non vengono provati.
  --to host:port     Solo quella porta TCP (niente pathfind).

Autenticazione
  Il PSK deve coincidere. Preferire --key-file. --key avvisa perché il segreto
  compare in ps. BH_PSK se entrambi i flag sono vuoti. File chiave così com’è
  (newline finale tolta). L’output di genkey è valido. Minimo 16 byte.
  --key-id ID  Tenant SNI per un collettore --key-dir. Predefinito: nome di
               --key-file senza .key (acme.key → acme).
  Un collega consegna una copia del .key (stessi byte del collettore).
  Vedi docs/HOWTO-keys.md.
  --slot ID  Slot del collettore su un relay Fetchy. Non è una password.
             Vedi docs/HOWTO-relay.md.
  --relay-fallback HOST  Altro relay dello stesso collettore, provato in ordine
             se --to non risponde (ripetibile).

Pratica
  --case TAG   Opzionale. Lettere, cifre, trattino, underscore; max 128.
               Scritto sul manifesto. Il ricevitore mette in <output>/<TAG>/.
               Stesso --case per riprendere. Senza --case, file in --output.

Piano dati
  --connections N    Flussi TLS paralleli (predefinito 4, 1–16).
  --piece-size MiB   Potenza di due, 1–16 (predefinito 4 MiB).
  --block-size KiB   Potenza di due, 16–1024, ≤ pezzo (predefinito 256 KiB).
  --keepalive SEC    Scrittura vuota dopo silenzio (predefinito 120; 0 off).
  --digest LIST      Hash dell’intero file: sha256, sha3-256 o entrambi.
  --log PATH         Record JSON a fine corsa. Una directory PATH dà un file
                     con timestamp. Il PSK non viene registrato.
  --exclude GLOB     Solo invio di directory. Ripetibile.
  --chunk-size       Rimosso. Usare --piece-size e --block-size.
  --rate-limit RATE  Limite per tutte le connessioni insieme, byte/s,
                     unità binarie (512KB, 10MB; minimo 16KB). Solo mittente.
  --compress lz4     LZ4 per blocco, solo dove conviene. Spento per
                     impostazione predefinita. Hash sui byte originali. Un
                     ricevitore vecchio riceve blocchi normali, con un avviso.
  --skip-zero        Blocchi di zeri come intestazione breve; il ricevitore
                     scrive gli zeri. Spento per impostazione predefinita.

Ripresa
  Qualsiasi interruzione (Ctrl-C, idle, NAT, percorso) è la stessa: i byte di
  destinazione e <output>/.fetchy-state/ restano. Rieseguire la stessa send
  (stesso percorso, --to, --case). Il ricevitore riprende dai file, non
  dall’UUID, e conferma i pezzi già presenti. Perdita di percorso: fino a 8
  riconnessioni.

  --persist tiene send durante i blackout ISP: nuovi tentativi con attesa
  (2s … 2m) finché ogni pezzo è have, o Ctrl-C. Chiave errata e I/O dest
  escono comunque.

  In ripresa il mittente salta il prefisso già presente e invia solo i pezzi
  mancanti. --digest non rilegge quel prefisso; la destinazione è hashed a
  trasferimento completo. Sorgente non seekable: Resume scan sequenziale.

Segnali
  SIGINT / SIGTERM annullano send. Lo stato parziale resta per la ripresa.

Sleep
  send blocca lo sleep idle fino all’uscita (Windows, macOS, Linux).
  Lo schermo può spegnersi. Chiudere il coperchio o Sospensione spegne
  comunque la macchina. --allow-sleep disattiva questo blocco.

Vedi anche
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`
