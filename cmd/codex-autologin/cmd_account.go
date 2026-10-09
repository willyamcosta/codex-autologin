package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/term"

	"codex-autologin/internal/session"
)

func handleList(store *session.Store) {
	if store == nil {
		fmt.Fprintln(os.Stderr, "error: session store unavailable")
		os.Exit(1)
	}
	list, err := store.List()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error listing accounts: %v\n", err)
		os.Exit(1)
	}
	if len(list) == 0 {
		fmt.Println("No stored accounts.")
		return
	}
	for _, a := range list {
		fmt.Printf("- %s (updated: %s)\n", a.Email, a.UpdatedAt.Format("2006-01-02 15:04:05"))
	}
}

func handleDelete(args []string, store *session.Store) {
	if store == nil {
		fmt.Fprintln(os.Stderr, "error: session store unavailable")
		os.Exit(1)
	}
	email := resolveDeleteEmail(args, store)
	if email == "" {
		fmt.Fprintln(os.Stderr, "usage: codex-autologin delete <email>")
		os.Exit(1)
	}
	if err := store.Delete(email); err != nil {
		fmt.Fprintf(os.Stderr, "error deleting account: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Deleted account %s\n", email)
}

func resolveDeleteEmail(args []string, store *session.Store) string {
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		return strings.TrimSpace(args[0])
	}
	list, err := store.List()
	if err != nil || len(list) == 0 {
		return ""
	}
	if len(list) == 1 {
		ans := promptTerminalInput(fmt.Sprintf("Delete account %s? [y/N]: ", list[0].Email))
		if strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
			return list[0].Email
		}
		return ""
	}
	return selectAccountTTY(list)
}

func promptInput(prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	scanner := bufio.NewScanner(os.Stdin)
	if scanner.Scan() {
		return strings.TrimSpace(scanner.Text())
	}
	return ""
}

func promptPassword(prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	bytePass, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(bytePass))
}
