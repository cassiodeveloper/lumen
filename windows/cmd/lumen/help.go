// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	_ "embed"
)

//go:embed ajuda.html
var helpTemplate []byte

//go:embed crucifixo.svg
var crucifix []byte

//go:embed oracoes.js
var prayers []byte

// helpPage builds the help page. The crucifix, verses and prayers are
// in the file only when the family asked for it in the LUMEN panel.
func helpPage(catholic bool) []byte {
	cross, words := crucifix, prayers
	if !catholic {
		cross, words = nil, nil
	}
	b := bytes.Replace(helpTemplate, []byte("<!--CRUCIFIX-->"), cross, 1)
	b = bytes.Replace(b, []byte("/*FAITH*/"), words, 1)
	if !catholic {
		return b
	}
	return bytes.Replace(b, []byte(`data-catholic="0"`), []byte(`data-catholic="1"`), 1)
}
