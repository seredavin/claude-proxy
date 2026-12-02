package main

import (
	"errors"
	"flag"
	"net/url"
	"strconv"
	"strings"

	"github.com/seredavin/claude-proxy/internal/config"
	"github.com/seredavin/claude-proxy/internal/launcher"
)

func bindLocalLiteLLM(fs *flag.FlagSet) {
	fs.Bool("litellm", false, "запустить OpenCode через LiteLLM (CLAUDE_PROXY_LITELLM)")
	fs.String("litellm-model", "", "псевдоним модели LiteLLM для --client opencode (CLAUDE_PROXY_LITELLM_MODEL)")
	fs.Bool("allow-http-upstream", false, "разрешить HTTP до LiteLLM без шифрования (CLAUDE_PROXY_ALLOW_HTTP_UPSTREAM)")
}

func planLocalLiteLLM(raw *config.Raw, fs *flag.FlagSet, getenv config.Getenv, explicit map[string]bool) (*launcher.LiteLLMOptions, error) {
	value := func(name, key string) string {
		if explicit[name] {
			return strings.TrimSpace(fs.Lookup(name).Value.String())
		}
		return strings.TrimSpace(getenv(key))
	}
	model := value("litellm-model", "CLAUDE_PROXY_LITELLM_MODEL")
	enabled := false
	if v := value("litellm", "CLAUDE_PROXY_LITELLM"); v != "" {
		var err error
		enabled, err = strconv.ParseBool(v)
		if err != nil {
			return nil, errors.New("CLAUDE_PROXY_LITELLM: ожидается true или false")
		}
	}
	allowHTTP := false
	if v := value("allow-http-upstream", "CLAUDE_PROXY_ALLOW_HTTP_UPSTREAM"); v != "" {
		var err error
		allowHTTP, err = strconv.ParseBool(v)
		if err != nil {
			return nil, errors.New("CLAUDE_PROXY_ALLOW_HTTP_UPSTREAM: ожидается true или false")
		}
	}
	if !enabled && model == "" {
		if allowHTTP {
			return nil, errors.New("--allow-http-upstream требует --litellm или --litellm-model")
		}
		return nil, nil
	}
	if client := fs.Lookup("client"); client == nil || client.Value.String() != "opencode" {
		return nil, errors.New("режим LiteLLM требует --client opencode")
	}
	if raw.Mode != string(config.ModeOAuth) || raw.UpstreamKey != "" || raw.UpstreamRoutes != "" || raw.UpstreamRouteKeys != "" ||
		raw.OpenAIUpstream != "" || raw.OpenAIRoutes != "" ||
		value("upstream-chatgpt", "CLAUDE_PROXY_UPSTREAM_CHATGPT") != "" ||
		value("upstream-chatgpt-profile", "CLAUDE_PROXY_UPSTREAM_CHATGPT_PROFILE") != "" {
		return nil, errors.New("LiteLLM требует режим oauth без маршрутов ChatGPT и пропусков внешнего звена")
	}
	if strings.TrimSpace(raw.MaskRules) == "" || (raw.MaskOnError != "" && raw.MaskOnError != string(config.MaskClosed)) {
		return nil, errors.New("LiteLLM требует --mask-rules и --mask-on-error closed")
	}
	upstream, err := url.Parse(strings.TrimSpace(raw.Upstream))
	if err != nil || upstream.Hostname() == "" || upstream.User != nil || upstream.RawQuery != "" || upstream.ForceQuery || upstream.Fragment != "" || raw.Upstream == config.Defaults().Upstream {
		return nil, errors.New("задайте адрес LiteLLM в --upstream/CLAUDE_PROXY_UPSTREAM (без учётных данных, query и fragment)")
	}
	if upstream.Scheme == "http" && !allowHTTP {
		return nil, errors.New("LiteLLM по HTTP требует явного разрешения: --allow-http-upstream или CLAUDE_PROXY_ALLOW_HTTP_UPSTREAM=true")
	}
	// OpenCode добавляет /v1 сам; сохраняем любой префикс перед ним.
	if strings.HasSuffix(strings.TrimRight(upstream.EscapedPath(), "/"), "/v1") {
		raw.Upstream = strings.TrimSuffix(strings.TrimRight(upstream.String(), "/"), "/v1")
	}
	apiKey := strings.TrimSpace(getenv("LITELLM_API_KEY"))
	upstreamKey := strings.TrimSpace(getenv("CORP_LLM_API_KEY"))
	if apiKey == "" || upstreamKey == "" {
		return nil, errors.New("задайте LITELLM_API_KEY и CORP_LLM_API_KEY в env-файле или окружении")
	}
	raw.AllowHTTPUpstream = allowHTTP
	return &launcher.LiteLLMOptions{Model: model, APIKey: apiKey, UpstreamKey: upstreamKey}, nil
}
