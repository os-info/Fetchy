package i18n

import (
	"strings"
	"testing"

	"golang.org/x/text/language"
)

func TestParse_EmptyAndUnknown(t *testing.T) {
	if Parse("") != language.English {
		t.Fatal("empty")
	}
	if Parse("???") != language.English {
		t.Fatalf("garbage tag -> %s", Parse("???"))
	}
	if Parse("nl") == language.English {
		t.Fatal("nl without catalog must stay nl")
	}
}

func TestFromEnv_FetchyLangWins(t *testing.T) {
	t.Setenv("LANG", "fr_FR.UTF-8")
	t.Setenv("FETCHY_LANG", "de")
	got := FromEnv()
	if got.String() != "de" {
		t.Fatalf("FromEnv=%s, want de", got)
	}
}

func TestParse_Shipped(t *testing.T) {
	cases := []struct {
		in   string
		want language.Tag
	}{
		{"ru", language.Russian},
		{"ru-RU", language.Russian},
		{"de", language.German},
		{"fr", language.French},
		{"es", language.Spanish},
		{"zh", language.SimplifiedChinese},
		{"zh-CN", language.SimplifiedChinese},
		{"pt", language.MustParse("pt-BR")},
		{"pt-BR", language.MustParse("pt-BR")},
		{"ja", language.Japanese},
		{"ko", language.Korean},
		{"it", language.Italian},
	}
	for _, tc := range cases {
		got := Parse(tc.in)
		if got != tc.want {
			t.Errorf("Parse(%q)=%s want %s", tc.in, got, tc.want)
		}
	}
}

func TestT_EnglishFallback(t *testing.T) {
	Set(language.English)
	if T("hello %s", "x") != "hello x" {
		t.Fatal(T("hello %s", "x"))
	}
	Set(language.Make("xx"))
	if T("hello %s", "y") != "hello y" {
		t.Fatalf("fallback %q", T("hello %s", "y"))
	}
	Set(language.English)
}

func TestT_RussianCatalog(t *testing.T) {
	Set(language.Russian)
	t.Cleanup(func() { Set(language.English) })
	got := T(KWaiting)
	if got != "Ожидание отправителя..." {
		t.Fatalf("got %q", got)
	}
	got = T(KSending, "a.bin", "host")
	if got != "Отправка a.bin на host\n" {
		t.Fatalf("got %q", got)
	}
	got = T(KResumeScan, 1.0, 2.0, 50.0, 10.0, "1m0s")
	if !strings.Contains(got, "Сканирование") {
		t.Fatalf("resume scan ru %q", got)
	}
	if T("not a catalog key") != "not a catalog key" {
		t.Fatal("missing key must stay English")
	}
}

func TestT_AllShippedWaiting(t *testing.T) {
	t.Cleanup(func() { Set(language.English) })
	want := map[language.Tag]string{
		language.Russian:            "Ожидание отправителя...",
		language.German:             "Warte auf Sender...",
		language.French:             "En attente de l’émetteur...",
		language.Spanish:            "Esperando al emisor...",
		language.SimplifiedChinese:  "等待发送端...",
		language.MustParse("pt-BR"): "Aguardando o remetente...",
		language.Japanese:           "送信側を待っています...",
		language.Korean:             "송신 대기 중...",
		language.Italian:            "In attesa del mittente...",
	}
	for tag, w := range want {
		Set(tag)
		if got := T(KWaiting); got != w {
			t.Errorf("%s: got %q want %q", tag, got, w)
		}
	}
}
