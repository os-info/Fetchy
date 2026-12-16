package i18n

const sendLongFR = `Envoyer un fichier ou un répertoire à un récepteur Fetchy (protocole v2).

L’argument est un fichier ou un répertoire. Les répertoires sont parcourus ;
les chemins relatifs sont conservés. Relancer la même commande pour reprendre :
le récepteur reconstruit un bitfield have d’après les hachages des pièces
sur disque ; seules les pièces manquantes sont envoyées.

Adresse
  --to host          Contrôle HTTPS sur host:443, puis choix de chemin
                     (tcp/443, tcp/80, quic/443 ou https-mux). :443
                     injoignable est fatal ; les autres ports ne sont pas tentés.
  --to host:port     Ce port TCP seulement (pas de pathfind).

Authentification
  Le PSK doit correspondre. Préférer --key-file. --key avertit car le secret
  apparaît dans ps. BH_PSK si les deux drapeaux sont vides. Fichier de clé
  tel quel (newline finale retirée). Sortie genkey valable. Minimum 16 octets.
  --key-id ID  Locataire SNI pour un collecteur --key-dir. Défaut : nom de
               --key-file sans .key (acme.key → acme). Omettre pour les
               collecteurs 1.2.x à une clé.
  Un collègue remet une copie du .key (mêmes octets que sur le collecteur).
  Voir docs/HOWTO-keys.md.
  --slot ID  Slot collecteur sur un relais Fetchy (optionnel s’il n’y en a qu’un).
             Pas un mot de passe. Voir docs/HOWTO-relay.md.
  --relay-fallback HOST  Autre relais du même collecteur, essayé dans l’ordre
             si --to est injoignable (répétable).

Dossier
  --case TAG   Optionnel. Lettres, chiffres, tiret, souligné ; max 128.
               Écrit sur le manifeste. Le récepteur range sous
               <output>/<TAG>/ (et l’état de reprise). Même --case pour
               reprendre. Sans --case, fichiers dans --output. --case n’est
               pas un secret.

Plan de données
  --connections N    Flux TLS parallèles (défaut 4, 1–16).
  --piece-size MiB   Puissance de deux, 1–16 (défaut 4 MiB).
  --block-size KiB   Puissance de deux, 16–1024, ≤ pièce (défaut 256 KiB).
  --keepalive SEC    Écriture vide après silence (défaut 120 ; 0 désactive).
  --digest LIST      Empreinte du fichier après transfert : sha256, sha3-256
                     ou les deux. Affichée des deux côtés.
  --log PATH         Journal JSON en fin de course. Un répertoire PATH donne
                     un fichier horodaté. Le PSK n’est pas journalisé.
  --exclude GLOB     Envoi de répertoire seulement. Répétable.
  --chunk-size       Retiré. Utiliser --piece-size et --block-size.
  --rate-limit RATE  Plafond pour toutes les connexions ensemble, octets/s,
                     unités binaires (512KB, 10MB ; minimum 16KB). Émetteur seul.
  --compress lz4     LZ4 par bloc, seulement si rentable. Désactivé par
                     défaut. Empreintes sur les octets d’origine. Un ancien
                     récepteur reçoit des blocs normaux, avec une note.
  --skip-zero        Blocs nuls envoyés en simple en-tête ; le récepteur
                     écrit les zéros. Désactivé par défaut.

Reprise
  Toute coupure (Ctrl-C, idle, NAT, chemin) est la même : octets destination
  et <output>/.fetchy-state/ restent. Relancer la même send (même chemin,
  --to, --case). Le récepteur reprend d’après les fichiers, pas l’UUID, et
  acquitte les pièces déjà présentes. Perte de chemin : jusqu’à 8 reconnexions.

  --persist garde send malgré les coupures FAI : nouvelles tentatives avec
  pause (2s … 2m) jusqu’à ce que chaque pièce soit have, ou Ctrl-C. Mauvaise
  clé et I/O dest quittent quand même.

  À la reprise, l’émetteur saute le préfixe déjà présent et n’envoie que
  les pièces manquantes. --digest ne relit pas ce préfixe ; la destination
  est hachée à la fin. Source non seekable : Resume scan séquentiel.

Signaux
  SIGINT / SIGTERM annulent send. L’état partiel est conservé.

Veille
  send empêche la mise en veille jusqu’à la fin (Windows, macOS, Linux).
  L’écran peut s’éteindre. Fermer le capot ou Veille endort encore la machine.
  --allow-sleep désactive ce maintien.

Voir aussi
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`

const sendLongES = `Enviar un archivo o directorio a un receptor Fetchy (protocolo v2).

El argumento es un archivo o un directorio. Los directorios se recorren;
las rutas relativas se conservan. Vuelva a ejecutar el mismo comando para
reanudar: el receptor reconstruye un bitfield have a partir de hashes de
piezas en disco y solo se envían las que faltan.

Dirección
  --to host          Control HTTPS en host:443 y luego pathfind
                     (tcp/443, tcp/80, quic/443 o https-mux). Si :443 no
                     responde, es fatal; no se prueban otros puertos.
  --to host:port     Solo ese puerto TCP (sin pathfind).

Autenticación
  El PSK debe coincidir. Prefiera --key-file. --key avisa porque el secreto
  aparece en ps. BH_PSK si ambos flags están vacíos. El archivo de clave
  se usa tal cual (se quita el salto final). La salida de genkey vale.
  Mínimo 16 bytes.
  --key-id ID  Inquilino SNI para un colector --key-dir. Por defecto el
               nombre de --key-file sin .key (acme.key → acme).
  Un compañero entrega una copia del .key (mismos bytes que en el colector).
  Véase docs/HOWTO-keys.md.
  --slot ID  Ranura del colector en un relé Fetchy. No es una contraseña.
             Véase docs/HOWTO-relay.md.
  --relay-fallback HOST  Otro relé del mismo colector; se prueba en orden si
             --to no responde (repetible).

Caso
  --case TAG   Opcional. Letras, dígitos, guion, subrayado; máx. 128.
               Va en el manifiesto. El receptor guarda en <output>/<TAG>/.
               El mismo --case para reanudar. Sin --case, archivos en --output.

Plano de datos
  --connections N    Flujos TLS paralelos (por defecto 4, 1–16).
  --piece-size MiB   Potencia de dos, 1–16 (por defecto 4 MiB).
  --block-size KiB   Potencia de dos, 16–1024, ≤ pieza (por defecto 256 KiB).
  --keepalive SEC    Escritura vacía tras silencio (por defecto 120; 0 off).
  --digest LIST      Hash de todo el archivo: sha256, sha3-256 o ambos.
  --log PATH         Registro JSON al final. Un directorio PATH da un archivo
                     con marca de tiempo. No registra el PSK.
  --exclude GLOB     Solo envío de directorio. Repetible.
  --chunk-size       Eliminado. Use --piece-size y --block-size.
  --rate-limit RATE  Límite para todas las conexiones juntas, bytes/s,
                     unidades binarias (512KB, 10MB; mínimo 16KB). Solo emisor.
  --compress lz4     LZ4 por bloque, solo donde compensa. Desactivado por
                     defecto. Hashes sobre los bytes originales. Un receptor
                     antiguo recibe bloques normales, con un aviso.
  --skip-zero        Bloques de ceros como cabecera corta; el receptor
                     escribe los ceros. Desactivado por defecto.

Reanudación
  Cualquier corte (Ctrl-C, idle, NAT, ruta) es igual: los bytes de destino y
  <output>/.fetchy-state/ permanecen. Vuelva a ejecutar el mismo send (misma
  ruta, --to, --case). El receptor reanuda por los archivos, no por el UUID,
  y confirma las piezas que ya tiene. Pérdida de ruta: hasta 8 reconexiones.

  --persist mantiene send ante cortes del ISP: reintentos con espera
  (2s … 2m) hasta que cada pieza esté have, o Ctrl-C. Clave mala e I/O
  de destino sí terminan.

  Al reanudar el emisor salta el prefijo ya presente y solo envía piezas
  que faltan. --digest no relee ese prefijo; el destino se hashea al
  completar. Si la fuente no admite seek, sigue el Resume scan secuencial.

Señales
  SIGINT / SIGTERM cancelan send. El estado parcial se conserva.

Suspensión
  send impide la suspensión por inactividad hasta salir (Windows, macOS, Linux).
  La pantalla puede apagarse. Cerrar la tapa o Suspender sí apaga la máquina.
  --allow-sleep desactiva esta retención.

Véase también
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`

const sendLongZH = `向 Fetchy 接收端发送文件或目录（协议 v2）。

参数是文件或目录。目录会被遍历；相对路径在接收端保留。再次运行同一命令即可续传：
接收端根据磁盘上的分片哈希重建 have 位图，只发送缺失分片。

寻址
  --to host          在 host:443 做 HTTPS 控制，然后 pathfind
                     （tcp/443、tcp/80、quic/443 或 https-mux）。:443
                     不可达即为失败；不会尝试其他端口。
  --to host:port     只拨该 TCP 端口（不做 pathfind）。

认证
  PSK 必须与接收端一致。优先 --key-file。--key 会警告，因为密钥出现在 ps 中。
  两个标志都空时读 BH_PSK。密钥文件原样使用（去掉末尾换行）。genkey 输出可用。
  最少 16 字节。
  --key-id ID  --key-dir 采集端的 SNI 租户。默认是 --key-file 去掉 .key 的文件名。
  同事交付该客户 .key 的副本（与采集端字节相同）。见 docs/HOWTO-keys.md。
  --slot ID  中继上的采集槽（仅一个采集端时可省略）。不是密码。见 docs/HOWTO-relay.md。
  --relay-fallback HOST  同一采集端的备用中继，--to 不可达时按顺序尝试（可重复）。

案件标签
  --case TAG   可选。字母、数字、连字符、下划线；最长 128。
               写入清单。接收端存到 <output>/<TAG>/（续传状态也在那里）。
               续传使用同一 --case。无 --case 则写入 --output。--case 不是口令。

数据面
  --connections N    并行 TLS 流（默认 4，范围 1–16）。
  --piece-size MiB   2 的幂，1–16（默认 4 MiB）。
  --block-size KiB   2 的幂，16–1024，不超过分片（默认 256 KiB）。
  --keepalive SEC    静默后写空帧（默认 120；0 关闭）。
  --digest LIST      传完后的整文件哈希：sha256、sha3-256 或两者。
  --log PATH         结束时写 JSON 传输记录。目录 PATH 会生成带时间戳的文件。不记录 PSK。
  --exclude GLOB     仅目录发送。可重复。
  --chunk-size       已移除。请用 --piece-size 和 --block-size。
  --rate-limit RATE  所有数据连接合计的上限，字节/秒，二进制单位（512KB、10MB；最低 16KB）。仅发送端。
  --compress lz4     按块 LZ4，只在有收益的块上使用。默认关闭。哈希基于原始字节。旧接收端收到普通块，并打印提示。
  --skip-zero        全零块只发送短头；接收端写入零。默认关闭。

续传
  任何中断（Ctrl-C、空闲、NAT、路径）都一样：目标字节和
  <output>/.fetchy-state/ 保留。再跑同一 send（同一路径、--to、--case）。
  接收端按文件而不是传输 UUID 续传，并确认已有分片。中途丢路径最多重连 8 次。

  --persist 在运营商断网时保持 send：按 2 秒…1 小时递增重拨，直到全部分片
  have，或 Ctrl-C。错误密钥和目标磁盘错误仍会退出。

  续传时发送端会 seek 过已有前缀，只发送缺失分片。--digest 不再重读该前缀；
  传完后对目标做整文件哈希。若源无法 seek，则仍顺序 Resume scan。

信号
  SIGINT / SIGTERM 取消 send。部分目标状态保留以便续传。

空闲睡眠
  send 在退出前阻止操作系统空闲睡眠（Windows、macOS、Linux）。
  屏幕仍可能熄灭。合盖或选择睡眠仍会挂起机器。--allow-sleep 关闭此抑制。

另见
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`
