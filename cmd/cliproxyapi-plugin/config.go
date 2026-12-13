package main

import (
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// defaultHelperExecutable is a variable so packagers can pin the helper path (-ldflags "-X main.defaultHelperExecutable=...").
var defaultHelperExecutable = "codex-autologin"

type pluginConfig struct {
	Executable  string `yaml:"executable"`
	SessionFile string `yaml:"session-file"`
	ProxyURL    string `yaml:"proxy-url"`
}

var currentConfig = struct {
	sync.RWMutex
	value pluginConfig
}{value: pluginConfig{Executable: defaultHelperExecutable}}

func applyConfigYAML(raw []byte) error {
	var parsed pluginConfig
	if len(raw) > 0 {
		if err := yaml.Unmarshal(raw, &parsed); err != nil {
			return err
		}
	}
	parsed.Executable = strings.TrimSpace(parsed.Executable)
	if parsed.Executable == "" {
		parsed.Executable = defaultHelperExecutable
	}
	parsed.SessionFile = strings.TrimSpace(parsed.SessionFile)
	parsed.ProxyURL = strings.TrimSpace(parsed.ProxyURL)
	currentConfig.Lock()
	currentConfig.value = parsed
	currentConfig.Unlock()
	return nil
}

func loadConfig() pluginConfig {
	currentConfig.RLock()
	defer currentConfig.RUnlock()
	return currentConfig.value
}

// helperGlobalArgs are flags every codex-autologin invocation shares, placed before the subcommand.
func (cfg pluginConfig) helperGlobalArgs() []string {
	var args []string
	if cfg.SessionFile != "" {
		args = append(args, "--session-file", cfg.SessionFile)
	}
	if cfg.ProxyURL != "" {
		args = append(args, "--proxy", cfg.ProxyURL)
	}
	return args
}
