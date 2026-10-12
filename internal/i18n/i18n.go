// Package i18n picks a UI locale and formats operator strings.
// Flags, protocol, and forensic JSON stay English.
package i18n

import (
	"os"
	"strings"
	"sync"

	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

var (
	mu      sync.RWMutex
	current = language.English
	printer = message.NewPrinter(language.English)
)

// shippedByBase maps ISO base language → catalog tag we compile in.
// zh → Simplified Chinese; pt → Brazilian Portuguese.
var shippedByBase = map[string]language.Tag{
	"en": language.English,
	"ru": language.Russian,
	"de": language.German,
	"fr": language.French,
	"es": language.Spanish,
	"zh": language.SimplifiedChinese,
	"pt": language.MustParse("pt-BR"),
	"ja": language.Japanese,
	"ko": language.Korean,
	"it": language.Italian,
}

// Parse maps a BCP-47 tag to a shipped catalog when we have one.
// Empty or garbage → English. nl stays nl (English strings until a catalog exists).
func Parse(tag string) language.Tag {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return language.English
	}
	tag = strings.Split(tag, ".")[0] // strip .UTF-8
	tag = strings.ReplaceAll(tag, "_", "-")
	t, err := language.Parse(tag)
	if err != nil {
		return language.English
	}
	base, _ := t.Base()
	if known, ok := shippedByBase[base.String()]; ok {
		return known
	}
	return t
}

// FromEnv is FETCHY_LANG, then LANG / LC_ALL.
func FromEnv() language.Tag {
	if v := os.Getenv("FETCHY_LANG"); v != "" {
		return Parse(v)
	}
	if v := os.Getenv("LC_ALL"); v != "" {
		return Parse(v)
	}
	return Parse(os.Getenv("LANG"))
}

// Set changes the process UI language.
func Set(tag language.Tag) {
	if tag == language.Und {
		tag = language.English
	}
	mu.Lock()
	defer mu.Unlock()
	current = tag
	printer = message.NewPrinter(tag)
}

// Tag is the active UI language.
func Tag() language.Tag {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// T formats an English source string. Missing catalogs return the English text.
func T(key string, args ...any) string {
	mu.RLock()
	p := printer
	mu.RUnlock()
	if p == nil {
		return sprintfFallback(key, args...)
	}
	return p.Sprintf(key, args...)
}

func sprintfFallback(key string, args ...any) string {
	return message.NewPrinter(language.English).Sprintf(key, args...)
}
