package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/seredavin/claude-proxy/internal/auth"
	"github.com/seredavin/claude-proxy/internal/chatgpt"
	"github.com/seredavin/claude-proxy/internal/config"
	"github.com/seredavin/claude-proxy/internal/launcher"
)

// --- local -------------------------------------------------------------

// localPlan — всё, что команда local решила до старта звена.
type localPlan struct {
	cfg        *config.Config
	token      string // пропуск звена, уходит claude
	authToken  string // токен подписки, только для oauth
	claudePath string
	// upstream — адрес для строки запуска: маршрут метки токена звена или
	// общий апстрим.
	upstream        string
	refreshUpstream *url.URL
	refreshKey      string
	liteLLM         *launcher.LiteLLMOptions
}

func cmdLocal(args []string) error {
	fs := flag.NewFlagSet("local", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Использование: claude-proxy local [флаги] [-- аргументы клиента]

Поднимает звено без TLS на loopback, запускает выбранного клиента
и останавливает звено по его выходу. Аргументы после -- получает клиент.
OpenCode использует Responses API на маршруте ChatGPT или Chat Completions с --litellm-model.

Для внешнего звена задайте --upstream и --upstream-key либо
--upstream-routes и --upstream-route-keys для метки первого токена.
Для цепочки в режиме oauth нужен ANTHROPIC_AUTH_TOKEN.
Для OpenAI используйте claude-proxy chatgpt login и задайте
--openai-upstream или --openai-routes. Если OpenAI настроен на внешнем
шлюзе, используйте --upstream-chatgpt=true и пропуск этого маршрута.

Флаги:
`)
		fs.PrintDefaults()
	}
	raw := config.Bind(fs)
	envFile := fs.String("env-file", localConfigFile(), "файл настроек; отсутствие — не ошибка")
	client := fs.String("client", "claude", "клиент локального звена: claude или opencode")
	claude := fs.String("claude", "claude", "исполняемый файл claude")
	opencode := fs.String("opencode", "opencode", "исполняемый файл opencode")
	bindLocalLiteLLM(fs)
	fs.String("upstream-chatgpt", "", "внешний шлюз использует ChatGPT для выбранного пропуска (true/false)")
	fs.String("upstream-chatgpt-profile", "", "локальный профиль ChatGPT для обновления через внешний шлюз")
	logFile := fs.String("log-file", localLogFile(), "лог звена; в терминал он не пишется")
	if err := fs.Parse(args); err != nil {
		return err
	}

	getenv, err := envSource(*envFile)
	if err != nil {
		return err
	}
	var executable string
	switch *client {
	case "claude":
		executable = *claude
	case "opencode":
		executable = *opencode
	default:
		return fmt.Errorf("--client: ожидается claude или opencode")
	}
	plan, err := planLocal(raw, fs, getenv, executable, exec.LookPath)
	if err != nil {
		return err
	}

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	profiles := localChatGPTStore()
	if plan.cfg.ChatGPTChainProfile != "" {
		if err := profiles.ConfigureRefreshGateway(plan.refreshUpstream, plan.refreshKey); err != nil {
			return err
		}
		if _, err := profiles.AccessToken(ctx, plan.cfg.ChatGPTChainProfile); err != nil {
			return err
		}
	}
	if first, ok := plan.cfg.Tokens.First(); ok {
		if target := plan.cfg.OpenAIFor(first.Label); target != nil {
			if _, err := profiles.AccessToken(ctx, target.Profile); err != nil {
				return err
			}
		}
	}

	log, closeLog, err := fileLogger(*logFile, plan.cfg.LogFormat)
	if err != nil {
		return err
	}

	code, err := launcher.Run(ctx, launcher.Options{
		Config:       plan.cfg,
		Logger:       log,
		Token:        plan.token,
		AuthToken:    plan.authToken,
		ChatGPTToken: profiles.AccessToken,
		ClaudePath:   plan.claudePath,
		ClaudeArgs:   fs.Args(),
		OpenCode:     *client == "opencode",
		LiteLLM:      plan.liteLLM,
		Stdin:        os.Stdin,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
		Environ:      os.Environ(),
		Ready: func(baseURL string) {
			fmt.Fprintf(os.Stderr, "локальное звено %s → %s, лог: %s\n", baseURL, plan.upstream, *logFile)
			if plan.liteLLM != nil && plan.cfg.Upstream.Scheme == "http" {
				fmt.Fprintln(os.Stderr, "Внимание: LiteLLM подключён по HTTP; запросы и API-ключи идут без TLS.")
			}
		},
	})
	closeLog()
	if err != nil {
		return err
	}
	if code != 0 {
		os.Exit(code)
	}
	return nil
}

// planLocal достраивает конфигурацию звена и проверяет всё, без чего
// запускать его бессмысленно. Чистая функция ради тестов: окружение и поиск
// claude приходят параметрами.
func planLocal(raw *config.Raw, fs *flag.FlagSet, getenv config.Getenv, claude string,
	lookPath func(string) (string, error)) (*localPlan, error) {
	// Умолчания local ложатся до окружения: файл настроек может задать свой
	// loopback-адрес, а Resolve проверит, что он loopback.
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if !explicit["listen"] {
		raw.Listen = "127.0.0.1:0"
	}
	if !explicit["tls"] {
		raw.TLS = string(config.TLSNone)
	}

	config.ApplyEnv(raw, fs, getenv)

	if raw.TLS != string(config.TLSNone) {
		return nil, fmt.Errorf("команда local работает только без TLS (--tls none), задано %q", raw.TLS)
	}
	liteLLM, err := planLocalLiteLLM(raw, fs, getenv, explicit)
	if err != nil {
		return nil, err
	}

	// Пропуск одноразовый: живёт в памяти и в окружении claude.
	if raw.Tokens == "" {
		raw.Tokens = "local:" + auth.Generate()
	}

	cfg, err := config.Resolve(*raw)
	if err != nil {
		return nil, err
	}

	plan := &localPlan{cfg: cfg, upstream: cfg.Upstream.String(), liteLLM: liteLLM}
	first, ok := cfg.Tokens.First()
	if !ok {
		return nil, errors.New("набор токенов звена пуст — конфигурация не должна была пройти проверку")
	}
	plan.token = first.Value
	if liteLLM != nil {
		path, err := lookPath(claude)
		if err != nil {
			return nil, fmt.Errorf("не найден %s (задайте путь флагом --opencode): %w", claude, err)
		}
		plan.claudePath = path
		return plan, nil
	}
	openAI := cfg.OpenAIFor(first.Label)
	chainValue := getenv("CLAUDE_PROXY_UPSTREAM_CHATGPT")
	if chainValue == "" && fs.Lookup("upstream-chatgpt") != nil {
		chainValue = fs.Lookup("upstream-chatgpt").Value.String()
	}
	chainProfile := strings.TrimSpace(getenv("CLAUDE_PROXY_UPSTREAM_CHATGPT_PROFILE"))
	if chainProfile == "" && fs.Lookup("upstream-chatgpt-profile") != nil {
		chainProfile = fs.Lookup("upstream-chatgpt-profile").Value.String()
	}
	if chainProfile != "" {
		if !config.ValidProfileName(chainProfile) {
			return nil, fmt.Errorf("--upstream-chatgpt-profile: недопустимое имя профиля")
		}
		chainValue = "true"
		cfg.ChatGPTChainProfile = chainProfile
	}
	if chainValue != "" {
		enabled, err := strconv.ParseBool(chainValue)
		if err != nil {
			return nil, fmt.Errorf("--upstream-chatgpt: ожидается true или false")
		}
		if enabled {
			if openAI != nil || cfg.Mode != config.ModeOAuth {
				return nil, fmt.Errorf("--upstream-chatgpt требует внешний шлюз и режим oauth")
			}
			cfg.ChatGPTChainLabel = first.Label
			plan.authToken = plan.token
		}
	}
	if openAI != nil {
		if rt := routeForLabel(cfg.Routes, first.Label); rt != nil {
			plan.upstream = rt.Upstream.Host
		} else {
			plan.upstream = cfg.Upstream.Host
		}
		// Claude Code получает только локальный пропуск.
		plan.authToken = plan.token
	} else if rt := routeForLabel(cfg.Routes, first.Label); rt != nil {
		plan.upstream = rt.Upstream.Host
		if rt.Key == "" {
			return nil, fmt.Errorf("локальное звено работает только в цепочке: задайте --upstream-route-keys "+
				"или CLAUDE_PROXY_UPSTREAM_ROUTE_KEYS для маршрута метки %q", first.Label)
		}
	} else if cfg.UpstreamKey == "" {
		return nil, errors.New("локальное звено работает только в цепочке: задайте адрес и пропуск внешнего звена " +
			"(--upstream и --upstream-key, или --upstream-routes и --upstream-route-keys для метки " +
			strconv.Quote(first.Label) + "; переменные CLAUDE_PROXY_* — в файле настроек)")
	}
	if cfg.ChatGPTChainProfile != "" {
		plan.refreshUpstream, plan.refreshKey = cfg.Upstream, cfg.UpstreamKey
		if rt := routeForLabel(cfg.Routes, first.Label); rt != nil {
			plan.refreshUpstream, plan.refreshKey = rt.Upstream, rt.Key
		}
		if err := chatgpt.NewStore("").ConfigureRefreshGateway(plan.refreshUpstream, plan.refreshKey); err != nil {
			return nil, err
		}
	}
	if client := fs.Lookup("client"); client != nil && client.Value.String() == "opencode" &&
		openAI == nil && cfg.ChatGPTChainLabel == "" {
		return nil, errors.New("--client opencode требует маршрут ChatGPT: задайте --openai-upstream, --openai-routes или --upstream-chatgpt")
	}
	if cfg.Mode == config.ModeOAuth && openAI == nil && cfg.ChatGPTChainLabel == "" {
		plan.authToken = getenv("ANTHROPIC_AUTH_TOKEN")
		if plan.authToken == "" {
			return nil, errors.New("нет токена подписки: задайте ANTHROPIC_AUTH_TOKEN в окружении или файле настроек " +
				"(получить: claude setup-token)")
		}
	}

	path, err := lookPath(claude)
	if err != nil {
		pathFlag := "--claude"
		if client := fs.Lookup("client"); client != nil && client.Value.String() == "opencode" {
			pathFlag = "--opencode"
		}
		return nil, fmt.Errorf("не найден %s (ищется в PATH; путь можно задать флагом %s): %w", claude, pathFlag, err)
	}
	plan.claudePath = path
	return plan, nil
}

// routeForLabel — маршрут метки токена; nil, если маршрута нет.
func routeForLabel(routes []config.Route, label string) *config.Route {
	for i := range routes {
		if routes[i].Label == label {
			return &routes[i]
		}
	}
	return nil
}

// fileLogger — логгер звена в файл: каталог создаётся, файл дописывается.
func fileLogger(path, format string) (*slog.Logger, func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, nil, fmt.Errorf("каталог лога: %w", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("лог %s: %w", path, err)
	}
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	var handler slog.Handler = slog.NewTextHandler(f, opts)
	if format == "json" {
		handler = slog.NewJSONHandler(f, opts)
	}
	return slog.New(handler), func() { _ = f.Close() }, nil
}

// localConfigFile — $XDG_CONFIG_HOME/claude-proxy/local.env, без переменной —
// ~/.config/…: место для пользовательских настроек, оно же в документации.
func localConfigFile() string {
	return filepath.Join(xdgDir("XDG_CONFIG_HOME", ".config"), "claude-proxy", "local.env")
}

// localLogFile — $XDG_STATE_HOME/claude-proxy/local.log, без переменной —
// ~/.local/state/…: по XDG логи живут здесь; на macOS путь тоже приемлем.
func localLogFile() string {
	return filepath.Join(xdgDir("XDG_STATE_HOME", filepath.Join(".local", "state")), "claude-proxy", "local.log")
}

func xdgDir(env, fallback string) string {
	if dir := os.Getenv(env); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, fallback)
}
