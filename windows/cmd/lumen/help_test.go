package main

import (
	"bytes"
	"testing"
)

func TestHelpPage(t *testing.T) {
	off, on := helpPage(false), helpPage(true)
	if bytes.Contains(off, []byte("<svg")) || !bytes.Contains(off, []byte(`data-catholic="0"`)) {
		t.Error("crucifix without the choice")
	}
	if !bytes.Contains(on, []byte("<svg")) || !bytes.Contains(on, []byte(`data-catholic="1"`)) {
		t.Error("crucifix missing")
	}
}

func TestPrayersOnlyWhenChosen(t *testing.T) {
	for _, w := range []string{"Ave Maria", "Hail Mary", "Miguel", "1Cor 10,13", "CC BY 4.0"} {
		if bytes.Contains(helpPage(false), []byte(w)) {
			t.Errorf("%q without the choice", w)
		}
		if !bytes.Contains(helpPage(true), []byte(w)) {
			t.Errorf("%q missing", w)
		}
	}
}
