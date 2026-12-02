package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seredavin/claude-proxy/internal/config"
)

// planFrom разбирает args как cmdLocal и строит план на окружении env.
func planFrom(t *testing.T, args []string, env map[string]string, found bool) (*localPlan, error) {
	t.Helper()
	fs := flag.NewFlagSet("local", flag.ContinueOnError)
	raw := config.Bind(fs)
	client := fs.String("client", "claude", "")
	bindLocalLiteLLM(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string { return env[k] }
	lookPath := func(name string) (string, error) {
		if !found {
			return "", errors.New("executable file not found in $PATH")
		}
		return "/usr/local/bin/" + name, nil
	}
	return planLocal(raw, fs, getenv, *client, lookPath)
}

func TestPlanLocalLiteLLM(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "mask.rules")
	if err := os.WriteFile(rules, []byte("host *.corp.local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{
		"CLAUDE_PROXY_LITELLM_MODEL": "team/coder",
		"CLAUDE_PROXY_UPSTREAM":      "http://llm.example/gateway/v1/",
		"CLAUDE_PROXY_MASK_RULES":    rules,
		"LITELLM_API_KEY":            "gateway-test-key",
		"CORP_LLM_API_KEY":           "provider-test-key",
	}
	for _, tc := range []struct {
		name, key, value, want string
		args                   []string
	}{
		{name: "HTTP без разрешения", want: "явного разрешения"},
		{name: "HTTP из файла", key: "CLAUDE_PROXY_ALLOW_HTTP_UPSTREAM", value: "true"},
		{name: "HTTP из флага", args: []string{"--allow-http-upstream"}},
		{name: "каталог по флагу", args: []string{"--litellm", "--allow-http-upstream"}, key: "CLAUDE_PROXY_LITELLM_MODEL"},
		{name: "флаг важнее файла", args: []string{"--allow-http-upstream=false"}, key: "CLAUDE_PROXY_ALLOW_HTTP_UPSTREAM", value: "true", want: "явного разрешения"},
		{name: "нет ключа", args: []string{"--allow-http-upstream"}, key: "CORP_LLM_API_KEY", want: "CORP_LLM_API_KEY"},
		{name: "нет правил", key: "CLAUDE_PROXY_MASK_RULES", want: "--mask-rules"},
		{name: "fail open", key: "CLAUDE_PROXY_MASK_ON_ERROR", value: "open", want: "closed"},
		{name: "маршрут ChatGPT", key: "CLAUDE_PROXY_OPENAI_UPSTREAM", value: "profile:model", want: "без маршрутов ChatGPT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := make(map[string]string, len(base)+1)
			for k, v := range base {
				env[k] = v
			}
			if tc.key != "" {
				env[tc.key] = tc.value
			}
			plan, err := planFrom(t, append([]string{"--client", "opencode"}, tc.args...), env, true)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("ожидалась ошибка %q, получено %v", tc.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if plan.cfg.Upstream.String() != "http://llm.example/gateway" || plan.cfg.Mask == nil || plan.liteLLM.Model != env["CLAUDE_PROXY_LITELLM_MODEL"] ||
				plan.token == "" || plan.liteLLM.APIKey != base["LITELLM_API_KEY"] || plan.liteLLM.UpstreamKey != base["CORP_LLM_API_KEY"] {
				t.Fatal("неверная конфигурация LiteLLM")
			}
		})
	}
}

func TestPlanLocalОтказы(t *testing.T) {
	good := map[string]string{
		"CLAUDE_PROXY_UPSTREAM":     "https://edge.example.com:9443",
		"CLAUDE_PROXY_UPSTREAM_KEY": "EDGE",
		"ANTHROPIC_AUTH_TOKEN":      "sk-ant-oat01-x",
	}
	without := func(keys ...string) map[string]string {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		for _, k := range keys {
			delete(m, k)
		}
		return m
	}
	with := func(k, v string) map[string]string {
		m := without()
		m[k] = v
		return m
	}

	tests := []struct {
		name  string
		args  []string
		env   map[string]string
		found bool
		want  string // фрагмент текста ошибки
	}{
		{"tls из окружения", nil, with("CLAUDE_PROXY_TLS", "self"), true, "только без TLS"},
		{"tls флагом", []string{"--tls", "auto"}, good, true, "только без TLS"},
		{"нет пропуска внешнего звена", nil, without("CLAUDE_PROXY_UPSTREAM_KEY"), true, "только в цепочке"},
		{"нет апстрима", nil, without("CLAUDE_PROXY_UPSTREAM"), true, "upstream"},
		{"нет токена подписки", nil, without("ANTHROPIC_AUTH_TOKEN"), true, "claude setup-token"},
		{"внешний адрес", []string{"--listen", "0.0.0.0:9443"}, good, true, "none"},
		{"claude не найден", nil, good, false, "--claude"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := planFrom(t, tc.args, tc.env, tc.found)
			if err == nil {
				t.Fatal("ожидался отказ")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ошибка %q не содержит %q", err, tc.want)
			}
		})
	}
}

func TestPlanLocalУмолчанияИПропуск(t *testing.T) {
	env := map[string]string{
		"CLAUDE_PROXY_UPSTREAM":     "https://edge.example.com:9443",
		"CLAUDE_PROXY_UPSTREAM_KEY": "EDGE",
		"ANTHROPIC_AUTH_TOKEN":      "sk-ant-oat01-x",
	}
	first, err := planFrom(t, nil, env, true)
	if err != nil {
		t.Fatal(err)
	}
	if first.cfg.TLS != config.TLSNone || first.cfg.Listen != "127.0.0.1:0" {
		t.Errorf("умолчания: tls=%q listen=%q", first.cfg.TLS, first.cfg.Listen)
	}
	if first.cfg.UpstreamKey != "EDGE" || first.cfg.Upstream.Host != "edge.example.com:9443" {
		t.Errorf("апстрим из окружения не применился: %s / %q", first.cfg.Upstream, first.cfg.UpstreamKey)
	}
	if first.authToken != "sk-ant-oat01-x" || first.claudePath != "/usr/local/bin/claude" {
		t.Errorf("authToken=%q claudePath=%q", first.authToken, first.claudePath)
	}
	if len(first.token) < 32 {
		t.Errorf("пропуск не сгенерирован: %q", first.token)
	}
	if _, ok := first.cfg.Tokens.Lookup(first.token); !ok {
		t.Error("сгенерированный пропуск должен приниматься звеном")
	}

	second, err := planFrom(t, nil, env, true)
	if err != nil {
		t.Fatal(err)
	}
	if second.token == first.token {
		t.Error("пропуск должен быть новым на каждый запуск")
	}
}

func TestPlanLocalЯвныеЗначенияСохраняются(t *testing.T) {
	env := map[string]string{
		"CLAUDE_PROXY_UPSTREAM":     "https://edge.example.com:9443",
		"CLAUDE_PROXY_UPSTREAM_KEY": "EDGE",
		"CLAUDE_PROXY_LISTEN":       "[::1]:9443",
		"ANTHROPIC_AUTH_TOKEN":      "sk-ant-oat01-x",
	}
	plan, err := planFrom(t, []string{"--tokens", "mine:abc"}, env, true)
	if err != nil {
		t.Fatal(err)
	}
	if plan.cfg.Listen != "[::1]:9443" {
		t.Errorf("адрес из файла настроек должен перекрывать умолчание: %q", plan.cfg.Listen)
	}
	if plan.token != "abc" {
		t.Errorf("явный пропуск должен уходить claude как есть: %q", plan.token)
	}
}

func TestPlanLocalМаршрутВместоОбщегоПропуска(t *testing.T) {
	env := map[string]string{
		"CLAUDE_PROXY_UPSTREAM_ROUTES":     "local=https://edge.example.com:9443/base?param=value",
		"CLAUDE_PROXY_UPSTREAM_ROUTE_KEYS": "local=EDGE",
		"ANTHROPIC_AUTH_TOKEN":             "sk-ant-oat01-x",
	}
	plan, err := planFrom(t, nil, env, true)
	if err != nil {
		t.Fatalf("ключ маршрута должен заменять общий пропуск: %v", err)
	}
	if plan.upstream != "edge.example.com:9443" {
		t.Errorf("строка запуска должна показывать апстрим маршрута: %q", plan.upstream)
	}

	// Маршрут есть, но ключа ни у него, ни общего — цепочки нет.
	noKey := map[string]string{
		"CLAUDE_PROXY_UPSTREAM_ROUTES": "local=https://edge.example.com:9443",
		"ANTHROPIC_AUTH_TOKEN":         "sk-ant-oat01-x",
	}
	if _, err := planFrom(t, nil, noKey, true); err == nil || !strings.Contains(err.Error(), "только в цепочке") {
		t.Errorf("без ключа маршрута и общего пропуска ожидался отказ, получено: %v", err)
	}
	noKey["CLAUDE_PROXY_UPSTREAM"] = "https://default.example.com"
	noKey["CLAUDE_PROXY_UPSTREAM_KEY"] = "DEFAULT"
	if _, err := planFrom(t, nil, noKey, true); err == nil || !strings.Contains(err.Error(), "--upstream-route-keys") {
		t.Errorf("ожидался отказ с подсказкой о ключе маршрута, получено: %v", err)
	}
}

func TestPlanLocalРежимAPIKeyБезТокенаПодписки(t *testing.T) {
	env := map[string]string{
		"CLAUDE_PROXY_UPSTREAM":     "https://edge.example.com:9443",
		"CLAUDE_PROXY_UPSTREAM_KEY": "EDGE",
	}
	plan, err := planFrom(t, []string{"--mode", "apikey", "--api-key", "sk-ant-api03-x"}, env, true)
	if err != nil {
		t.Fatalf("в apikey токен подписки не нужен: %v", err)
	}
	if plan.authToken != "" {
		t.Errorf("authToken в apikey = %q", plan.authToken)
	}
}

func TestPlanLocalOpenAIWithoutAnthropicCredential(t *testing.T) {
	for _, flags := range [][]string{
		{"--openai-upstream", "personal:gpt-test"},
		{"--openai-routes", "local=personal:gpt-test"},
	} {
		plan, err := planFrom(t, flags, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		if plan.upstream != "api.openai.com" || plan.authToken != plan.token {
			t.Fatal("ожидался OpenAI и только локальный пропуск для Claude Code")
		}
		if target := plan.cfg.OpenAIFor("local"); target == nil || target.Profile != "personal" {
			t.Fatal("потерян выбранный профиль ChatGPT")
		}
	}
}

func TestPlanLocalRemoteChatGPT(t *testing.T) {
	env := map[string]string{
		"CLAUDE_PROXY_UPSTREAM":         "https://edge.example.com:9443",
		"CLAUDE_PROXY_UPSTREAM_KEY":     "remote-openai-gateway-token",
		"CLAUDE_PROXY_UPSTREAM_CHATGPT": "true",
	}
	plan, err := planFrom(t, nil, env, true)
	if err != nil {
		t.Fatal(err)
	}
	if plan.cfg.ChatGPTChainLabel != "local" || plan.authToken != plan.token || plan.cfg.HasOpenAI() {
		t.Fatal("локальный процесс должен использовать серверный маршрут без локального профиля")
	}
	delete(env, "CLAUDE_PROXY_UPSTREAM_KEY")
	if _, err := planFrom(t, nil, env, true); err == nil {
		t.Fatal("ожидался отказ без пропуска удалённого шлюза")
	}
}

func TestLocalClientOAuthProfileUsesSelectedGateway(t *testing.T) {
	env := map[string]string{
		"CLAUDE_PROXY_UPSTREAM":                 "https://gateway.example",
		"CLAUDE_PROXY_UPSTREAM_KEY":             "gateway-test",
		"CLAUDE_PROXY_UPSTREAM_CHATGPT_PROFILE": "personal",
	}
	got, err := planFrom(t, nil, env, true)
	if err != nil || got.cfg.ChatGPTChainProfile != "personal" || got.authToken != got.token ||
		got.refreshUpstream.Host != "gateway.example" || got.refreshKey != "gateway-test" {
		t.Fatalf("план клиентского OAuth: %v", err)
	}
	env["CLAUDE_PROXY_UPSTREAM"] = "https://gateway.example/path"
	if _, err := planFrom(t, nil, env, true); err == nil {
		t.Fatal("адрес с путём принят для OAuth")
	}
}
