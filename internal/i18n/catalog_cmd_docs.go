package i18n

import "golang.org/x/text/language"

// DocsShortEN and DocsLongEN are the help of fetchy docs. The help is
// translated; the manual it shows (internal/docs) is English only.
const DocsShortEN = "Read the built-in manual offline, or write it as HTML or man pages"

const DocsLongEN = `The manual is built into this program, so it works offline: the README,
the usage guide, customer keys, the relay, and how to verify a release.
The manual is in English.

  fetchy docs                      list the topics
  fetchy docs usage                read one topic (paged on a terminal)
  fetchy docs --html manual.html   the whole manual as one HTML file with a
                                   table of contents, stamped with this
                                   version; print it or save it as PDF
  fetchy docs --man DIR            man pages for every command

--raw prints a topic's Markdown source; --no-pager writes straight to the
terminal.`

func init() {
	for tag, tr := range docsHelp {
		register(tag, map[string]string{DocsShortEN: tr[0], DocsLongEN: tr[1]})
	}
}

var docsHelp = map[language.Tag][2]string{
	language.Russian: {
		"Читать встроенное руководство офлайн или записать его как HTML или man-страницы",
		`Руководство встроено в программу и работает без сети: README,
руководство по использованию, ключи клиентов, relay и проверка релиза.
Руководство на английском языке.

  fetchy docs                      список разделов
  fetchy docs usage                прочитать раздел (постранично в терминале)
  fetchy docs --html manual.html   всё руководство одним HTML-файлом с
                                   оглавлением и версией этой сборки;
                                   распечатайте или сохраните как PDF
  fetchy docs --man DIR            man-страницы для всех команд

--raw печатает исходный Markdown раздела; --no-pager пишет прямо в
терминал.`,
	},
	language.German: {
		"Das eingebaute Handbuch offline lesen oder als HTML oder Manpages schreiben",
		`Das Handbuch ist in das Programm eingebaut und funktioniert offline: README,
Benutzungsanleitung, Kundenschlüssel, Relay und Prüfung eines Releases.
Das Handbuch ist auf Englisch.

  fetchy docs                      Themen auflisten
  fetchy docs usage                ein Thema lesen (im Terminal seitenweise)
  fetchy docs --html manual.html   das ganze Handbuch als eine HTML-Datei mit
                                   Inhaltsverzeichnis und dieser Version;
                                   drucken oder als PDF speichern
  fetchy docs --man DIR            Manpages für alle Befehle

--raw gibt die Markdown-Quelle eines Themas aus; --no-pager schreibt direkt
ins Terminal.`,
	},
	language.French: {
		"Lire le manuel intégré hors ligne, ou l’écrire en HTML ou en pages man",
		`Le manuel est intégré au programme et fonctionne hors ligne : README,
guide d’utilisation, clés clients, relais et vérification d’une version.
Le manuel est en anglais.

  fetchy docs                      lister les sujets
  fetchy docs usage                lire un sujet (paginé dans un terminal)
  fetchy docs --html manual.html   tout le manuel en un seul fichier HTML avec
                                   table des matières et cette version ;
                                   à imprimer ou enregistrer en PDF
  fetchy docs --man DIR            pages man de toutes les commandes

--raw affiche la source Markdown d’un sujet ; --no-pager écrit directement
dans le terminal.`,
	},
	language.Spanish: {
		"Leer el manual integrado sin conexión, o escribirlo como HTML o páginas man",
		`El manual está integrado en el programa y funciona sin conexión: README,
guía de uso, claves de clientes, relay y cómo verificar una versión.
El manual está en inglés.

  fetchy docs                      listar los temas
  fetchy docs usage                leer un tema (paginado en un terminal)
  fetchy docs --html manual.html   todo el manual en un archivo HTML con
                                   índice y esta versión; imprímalo o
                                   guárdelo como PDF
  fetchy docs --man DIR            páginas man de todos los comandos

--raw imprime el Markdown de un tema; --no-pager escribe directamente en
el terminal.`,
	},
	language.SimplifiedChinese: {
		"离线阅读内置手册，或将其写为 HTML 或 man 手册页",
		`手册内置于本程序，离线可用：README、使用指南、客户密钥、relay
以及如何校验发行版。手册为英文。

  fetchy docs                      列出主题
  fetchy docs usage                阅读一个主题（终端中分页）
  fetchy docs --html manual.html   整本手册写为一个带目录的 HTML 文件，
                                   标注本程序版本；可打印或另存为 PDF
  fetchy docs --man DIR            为所有命令生成 man 手册页

--raw 输出主题的 Markdown 源文；--no-pager 直接写到终端。`,
	},
	language.MustParse("pt-BR"): {
		"Ler o manual embutido offline, ou gravá-lo como HTML ou páginas man",
		`O manual está embutido no programa e funciona offline: README, guia de
uso, chaves de clientes, relay e como verificar uma versão.
O manual está em inglês.

  fetchy docs                      listar os tópicos
  fetchy docs usage                ler um tópico (paginado no terminal)
  fetchy docs --html manual.html   o manual inteiro em um arquivo HTML com
                                   sumário e esta versão; imprima ou
                                   salve como PDF
  fetchy docs --man DIR            páginas man de todos os comandos

--raw imprime o Markdown de um tópico; --no-pager escreve direto no
terminal.`,
	},
	language.Japanese: {
		"内蔵マニュアルをオフラインで読む、または HTML や man ページとして書き出す",
		`マニュアルはこのプログラムに内蔵され、オフラインで使えます: README、
使い方ガイド、顧客キー、relay、リリースの検証方法。
マニュアルは英語です。

  fetchy docs                      トピック一覧
  fetchy docs usage                トピックを読む（端末ではページ送り）
  fetchy docs --html manual.html   マニュアル全体を目次付きの HTML 1 ファイルに
                                   書き出す（このバージョンを記載）。印刷または
                                   PDF として保存できます
  fetchy docs --man DIR            全コマンドの man ページ

--raw はトピックの Markdown ソースを表示し、--no-pager は端末に直接書きます。`,
	},
	language.Korean: {
		"내장 설명서를 오프라인으로 읽거나 HTML 또는 man 페이지로 저장",
		`설명서는 이 프로그램에 내장되어 오프라인으로 사용할 수 있습니다: README,
사용 안내서, 고객 키, relay, 릴리스 검증 방법.
설명서는 영어로 되어 있습니다.

  fetchy docs                      주제 목록
  fetchy docs usage                주제 하나 읽기 (터미널에서는 페이지 단위)
  fetchy docs --html manual.html   설명서 전체를 목차가 있는 HTML 파일 하나로
                                   저장 (이 버전 표시); 인쇄하거나 PDF로 저장
  fetchy docs --man DIR            모든 명령의 man 페이지

--raw는 주제의 Markdown 원본을 출력하고, --no-pager는 터미널에 바로 씁니다.`,
	},
	language.Italian: {
		"Leggere il manuale integrato offline, o scriverlo come HTML o pagine man",
		`Il manuale è integrato nel programma e funziona offline: README, guida
all’uso, chiavi dei clienti, relay e come verificare una release.
Il manuale è in inglese.

  fetchy docs                      elenca gli argomenti
  fetchy docs usage                legge un argomento (a pagine nel terminale)
  fetchy docs --html manual.html   tutto il manuale in un file HTML con
                                   indice e questa versione; da stampare
                                   o salvare come PDF
  fetchy docs --man DIR            pagine man di tutti i comandi

--raw stampa il sorgente Markdown di un argomento; --no-pager scrive
direttamente nel terminale.`,
	},
}
