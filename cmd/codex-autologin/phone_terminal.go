package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func (p *phonePrompter) openTerminal() {
	if p.reader != nil {
		return
	}
	input := os.Stdin
	p.output = os.Stderr
	if !term.IsTerminal(int(input.Fd())) {
		if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
			input, p.ownedTerminal = tty, tty
		}
	}
	if term.IsTerminal(int(input.Fd())) {
		p.terminal = input
	}
	p.reader = bufio.NewReader(input)
}

func (p *phonePrompter) Close() {
	if p.ownedTerminal != nil {
		_ = p.ownedTerminal.Close()
	}
}

func (p *phonePrompter) read(prompt string, hidden bool) (string, error) {
	_, _ = fmt.Fprint(p.output, prompt)
	var value string
	var err error
	if hidden && p.terminal != nil && p.reader.Buffered() == 0 {
		var raw []byte
		raw, err = term.ReadPassword(int(p.terminal.Fd()))
		value = string(raw)
		_, _ = fmt.Fprintln(p.output)
	} else {
		value, err = p.reader.ReadString('\n')
	}
	if err != nil && (err != io.EOF || value == "") {
		return "", errors.New("phone verification input ended")
	}
	value = strings.TrimSpace(value)
	if strings.EqualFold(value, "cancel") {
		return "", errors.New("phone verification cancelled")
	}
	return value, nil
}
