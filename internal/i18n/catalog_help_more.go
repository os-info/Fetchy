package i18n

const rootLongZH = `Fetchy 通过 TLS 1.3 与预共享密钥传输大文件和磁盘镜像。
传输按 piece/block 进行，并从磁盘上已有的字节续传。

典型采集端是一台公网主机上长期运行的 receive。发送端使用该主机名（端口 443）
或固定 host:port。认证是 PSK：发送端与接收端必须出示同一密钥。--case 是文件夹
标签，不是第二密码。一个 receive 进程可持有多把密钥：receive --key-dir DIR
（*.key 文件）和 send --key-id（或文件 acme.key）。文件落到
<output>/<key-id>/[<case>/]。单独的 --key-file 不变。

命令
  send             将文件或目录推送到接收端
  receive          监听传入传输
  acquire          将本地磁盘成像到文件或接收端
  generate-agent   构建内嵌配置的采集代理
  genkey           创建 PSK 文件
  verify           按已保存清单校验目标文件
  recover          NTFS MFT 提取 / 雕刻 / 扇区
  get              从 receive --depot 工具柜拉取文件
  redirect         将本机拼接到后端采集器（无 PSK）
  relay            双 NAT 公共会合点（不含客户 PSK）
  tokengen         创建中继令牌文件
  version          显示版本、提交与编译时间

完整命令参考：
  fetchy <command> --help
  fetchy help <command>

寻址
  --to host          在 host:443 上做 HTTPS 控制，然后 pathfind（TCP / QUIC / mux）
  --to host:port     仅该 TCP 端口；不做 pathfind
  acquire --to 与 generate-agent --server 规则相同。
  若前面有 redirector 或 Cloudflare Spectrum，--to / --server
  只能是前端主机名 — 绝不要写采集端 IP。

密钥
  --key-file PATH    推荐。文件内容即 PSK（一行）。
  --key STRING       会在进程列表中可见；共享主机上请避免。
  BH_PSK             仅在未设置 --key 和 --key-file 时使用。
  fetchy genkey      写入 32 字节随机数的 base64（或 --hex）。chmod 600。

退出码
  0   成功
  1   选项、网络、认证或传输错误（消息在 stderr）

语言
  --lang / FETCHY_LANG / LANG 选择界面（en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it）。标志、协议和取证 JSON 保持英语。
  缺少的字符串回退到英语。

Fetchy 由 osinfo.com 构建，以 Apache License 2.0 发布
（源码树中的 LICENSE）。可在这些条款下使用、研究与再分发。

另见
  docs/USAGE.md, LICENSE, https://osinfo.com`

const rootLongPT = `O Fetchy transfere arquivos grandes e imagens de disco em TLS 1.3 com uma chave pré-compartilhada.
As transferências são por pieces/blocks e retomam a partir dos bytes já no disco.

Um coletor típico é um receive de longa duração em um host público. Os remetentes
usam esse nome (porta 443) ou fixam host:port. A autenticação é a PSK:
remetente e receptor devem apresentar a mesma chave. --case é uma etiqueta de pasta,
não uma segunda senha. Um processo receive pode ter muitas chaves: receive --key-dir
DIR (arquivos *.key) e send --key-id (ou arquivo acme.key). Os arquivos vão para
<output>/<key-id>/[<case>/]. Um único --key-file não muda.

Comandos
  send             Enviar um arquivo ou diretório a um receptor
  receive          Ouvir transferências de entrada
  acquire          Imagear um disco local para arquivo ou receptor
  generate-agent   Gerar um agente com configuração embutida
  genkey           Criar um arquivo PSK
  verify           Conferir arquivos com um manifesto salvo
  recover          Extrair MFT NTFS / esculpir / setores
  get              Baixar um arquivo de um armário receive --depot
  redirect         Emendar este host a um coletor (sem PSK)
  relay            Encontro público com NAT nos dois lados (sem PSK do cliente)
  tokengen         Criar um arquivo de token de relay
  version          Mostrar versão, commit e hora da compilação

Referência completa de um comando:
  fetchy <command> --help
  fetchy help <command>

Endereçamento
  --to host          Controle HTTPS em host:443 e depois pathfind (TCP / QUIC / mux)
  --to host:port     Só essa porta TCP; sem pathfind
  A mesma regra para acquire --to e generate-agent --server.
  Se houver um redirector ou Cloudflare Spectrum na frente, --to / --server
  é só o nome da frente — nunca o IP do coletor.

Chaves
  --key-file PATH    Preferido. O conteúdo do arquivo é a PSK (uma linha).
  --key STRING       Visível na lista de processos; evite em hosts compartilhados.
  BH_PSK             Só quando --key e --key-file não estão definidos.
  fetchy genkey      Escreve 32 bytes aleatórios em base64 (ou --hex). chmod 600.

Status de saída
  0   sucesso
  1   erro de opção, rede, autenticação ou transferência (mensagem em stderr)

Idioma
  --lang / FETCHY_LANG / LANG escolhem a UI (en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it). Flags, protocolo e JSON forense permanecem em inglês.
  Cadeia ausente volta para o inglês.

O Fetchy é feito pela osinfo.com e publicado sob Apache License 2.0
(LICENSE na árvore-fonte). Livre para usar, estudar e redistribuir.

Veja também
  docs/USAGE.md, LICENSE, https://osinfo.com`

const rootLongJA = `Fetchy は事前共有鍵付き TLS 1.3 で大容量ファイルとディスクイメージを転送します。
転送は piece/block 単位で、ディスク上の既存バイトから再開します。

典型的なコレクタは公開ホスト上の常駐 receive です。送信側はそのホスト名（ポート 443）
または host:port のピンを使います。認証は PSK：送受信で同じ鍵が必要です。--case は
フォルダタグであり、第二のパスワードではありません。1 つの receive が多数の鍵を持てます：
receive --key-dir DIR（*.key）と send --key-id（または acme.key）。ファイルは
<output>/<key-id>/[<case>/] に入ります。単一の --key-file は従来どおりです。

コマンド
  send             ファイルまたはディレクトリを受信側へ送る
  receive          受信転送を待ち受ける
  acquire          ローカルディスクをファイルまたは受信側へイメージ化
  generate-agent   設定埋め込みエージェントを構築
  genkey           PSK ファイルを作成
  verify           保存済みマニフェストとファイルを照合
  recover          NTFS MFT 抽出 / カービング / セクタ
  get              receive --depot ロッカーからファイルを取得
  redirect         このホストをコレクタへスプライス（PSK なし）
  relay            双方 NAT 向けの公開会合点（顧客 PSK なし）
  tokengen         リレー用トークンファイルを作成
  version          バージョン、コミット、ビルド時刻を表示

コマンドの完全な参照：
  fetchy <command> --help
  fetchy help <command>

アドレス
  --to host          host:443 の HTTPS 制御のあと pathfind（TCP / QUIC / mux）
  --to host:port     その TCP ポートのみ。pathfind なし
  acquire --to と generate-agent --server も同じ規則です。
  前段に redirector または Cloudflare Spectrum がある場合、--to / --server
  はそのフロントのホスト名だけ — コレクタ IP は書かないでください。

鍵
  --key-file PATH    推奨。ファイル内容が PSK（1 行）。
  --key STRING       プロセス一覧に見える。共有ホストでは避ける。
  BH_PSK             --key も --key-file もないときだけ。
  fetchy genkey      32 バイト乱数を base64（または --hex）で書く。chmod 600。

終了ステータス
  0   成功
  1   フラグ、ネットワーク、認証、または転送エラー（stderr にメッセージ）

言語
  --lang / FETCHY_LANG / LANG が UI を選びます（en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it）。フラグ、プロトコル、鑑識 JSON は英語のままです。
  欠ける文字列は英語に戻ります。

Fetchy は osinfo.com が構築し、Apache License 2.0 で公開しています
（ソースツリーの LICENSE）。これらの条件で利用・研究・再配布できます。

関連
  docs/USAGE.md, LICENSE, https://osinfo.com`

const rootLongKO = `Fetchy 는 사전 공유 키와 함께 TLS 1.3 으로 대용량 파일과 디스크 이미지를 전송합니다.
전송은 piece/block 단위이며 디스크에 이미 있는 바이트부터 재개합니다.

일반적인 수집기는 공인 호스트에서 오래 실행되는 receive 입니다. 송신은 그 호스트명
(포트 443) 또는 host:port 고정을 씁니다. 인증은 PSK: 송신과 수신이 같은 키를
제시해야 합니다. --case 는 폴더 태그이며 두 번째 암호가 아닙니다. 한 receive 가
여러 키를 가질 수 있습니다: receive --key-dir DIR(*.key) 와 send --key-id
(또는 acme.key). 파일은 <output>/<key-id>/[<case>/] 에 저장됩니다. 단일
--key-file 은 그대로입니다.

명령
  send             파일 또는 디렉터리를 수신기로 보냄
  receive          들어오는 전송을 수신
  acquire          로컬 디스크를 파일 또는 수신기로 이미징
  generate-agent   설정이 내장된 에이전트 빌드
  genkey           PSK 파일 생성
  verify           저장된 매니페스트와 파일 검증
  recover          NTFS MFT 추출 / 카빙 / 섹터
  get              receive --depot 보관함에서 파일 가져오기
  redirect         이 호스트를 수집기에 스플라이스(PSK 없음)
  relay            양쪽 NAT를 위한 공개 랑데부 (고객 PSK 없음)
  tokengen         릴레이 토큰 파일 생성
  version          버전, 커밋, 빌드 시각 출력

명령 전체 참조:
  fetchy <command> --help
  fetchy help <command>

주소
  --to host          host:443 HTTPS 제어 후 pathfind(TCP / QUIC / mux)
  --to host:port     해당 TCP 포트만. pathfind 없음
  acquire --to 와 generate-agent --server 도 같습니다.
  앞에 redirector 또는 Cloudflare Spectrum 이 있으면 --to / --server 는
  프론트 호스트명만 — 수집기 IP 는 쓰지 마십시오.

키
  --key-file PATH    권장. 파일 내용이 PSK(한 줄).
  --key STRING       프로세스 목록에 보임. 공유 호스트에서는 피하십시오.
  BH_PSK             --key 와 --key-file 이 없을 때만.
  fetchy genkey      32바이트 난수를 base64(또는 --hex)로 기록. chmod 600.

종료 코드
  0   성공
  1   플래그, 네트워크, 인증 또는 전송 오류(stderr 메시지)

언어
  --lang / FETCHY_LANG / LANG 가 UI 를 고릅니다(en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it). 플래그, 프로토콜, 포렌식 JSON 은 영어입니다.
  없는 문자열은 영어로 돌아갑니다.

Fetchy 는 osinfo.com 이 만들고 Apache License 2.0 으로 공개합니다
(소스 트리의 LICENSE). 이 조건으로 사용, 연구, 재배포할 수 있습니다.

참고
  docs/USAGE.md, LICENSE, https://osinfo.com`

const rootLongIT = `Fetchy trasferisce file grandi e immagini disco su TLS 1.3 con una chiave precondivisa.
I trasferimenti sono a piece/block e riprendono dai byte già su disco.

Un collettore tipico è un receive di lunga durata su un host pubblico. I mittenti
usano quel nome (porta 443) o fissano host:port. L’autenticazione è la PSK:
mittente e ricevitore devono presentare la stessa chiave. --case è un’etichetta
di cartella, non una seconda password. Un processo receive può tenere molte chiavi:
receive --key-dir DIR (file *.key) e send --key-id (o file acme.key). I file
arrivano in <output>/<key-id>/[<case>/]. Il singolo --key-file è invariato.

Comandi
  send             Invia un file o una directory a un ricevitore
  receive          Ascolta i trasferimenti in arrivo
  acquire          Crea l’immagine di un disco locale su file o ricevitore
  generate-agent   Compila un agente con configurazione incorporata
  genkey           Crea un file PSK
  verify           Verifica i file rispetto a un manifesto salvato
  recover          Estrazione MFT NTFS / carving / settori
  get              Preleva un file da un locker receive --depot
  redirect         Unisce questo host a un collettore (nessuna PSK)
  relay            Rendezvous pubblico con NAT su entrambi i lati (niente PSK cliente)
  tokengen         Crea un file token di relay
  version          Stampa versione, commit e ora di compilazione

Riferimento completo di un comando:
  fetchy <command> --help
  fetchy help <command>

Indirizzamento
  --to host          Controllo HTTPS su host:443, poi pathfind (TCP / QUIC / mux)
  --to host:port     Solo quella porta TCP; niente pathfind
  La stessa regola per acquire --to e generate-agent --server.
  Se davanti c’è un redirector o Cloudflare Spectrum, --to / --server
  è solo il nome del front — mai l’IP del collettore.

Chiavi
  --key-file PATH    Preferito. Il contenuto del file è la PSK (una riga).
  --key STRING       Visibile nell’elenco processi; evitare su host condivisi.
  BH_PSK             Solo se non ci sono --key né --key-file.
  fetchy genkey      Scrive 32 byte casuali in base64 (o --hex). chmod 600.

Stato di uscita
  0   successo
  1   errore di flag, rete, autenticazione o trasferimento (messaggio su stderr)

Lingua
  --lang / FETCHY_LANG / LANG scelgono l’UI (en, ru, de, fr, es, zh-Hans,
  pt-BR, ja, ko, it). Flag, protocollo e JSON forense restano in inglese.
  Stringa mancante → inglese.

Fetchy è realizzato da osinfo.com e pubblicato sotto Apache License 2.0
(LICENSE nell’albero sorgente). Libero da usare, studiare e ridistribuire.

Vedi anche
  docs/USAGE.md, LICENSE, https://osinfo.com`
