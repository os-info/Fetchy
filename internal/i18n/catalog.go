package i18n

import (
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

func register(tag language.Tag, m map[string]string) {
	for en, tr := range m {
		if tr == "" || tr == en {
			continue
		}
		message.SetString(tag, en, tr)
	}
}
