package launcher

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/seredavin/claude-proxy/internal/config"
)

// LiteLLMOptions описывает маршрут Chat Completions. Пустая Model включает каталог.
type LiteLLMOptions struct {
	Model       string
	APIKey      string
	UpstreamKey string
}

func liteLLMEnviron(ctx context.Context, base []string, opts LiteLLMOptions, baseURL, token string) ([]string, error) {
	const provider = "claude-proxy-litellm"
	const apiKeyEnv = "LITELLM_API_KEY"
	const upstreamKeyEnv = "CORP_LLM_API_KEY"
	models := []config.OpenAIModel{{Alias: "coder", Model: opts.Model}}
	if opts.Model == "" {
		var err error
		models, err = discoverLiteLLMModels(ctx, baseURL, token, opts.APIKey)
		if err != nil {
			return nil, fmt.Errorf("каталог LiteLLM: %w; укажите модель через --litellm-model или CLAUDE_PROXY_LITELLM_MODEL", err)
		}
	}
	catalog := make(map[string]any, len(models))
	for _, model := range models {
		catalog[model.Alias] = map[string]any{
			"name": model.Model, "modelID": model.Model, "capabilities": map[string]bool{"tools": true},
		}
	}
	content, err := json.Marshal(map[string]any{
		"model": provider + "/" + models[0].Alias,
		"providers": map[string]any{provider: map[string]any{
			"name":    "LiteLLM (Claude Proxy)",
			"package": "@opencode/ai/providers/openai-compatible",
			"settings": map[string]any{
				"baseURL": baseURL + "/v1", "apiKey": "{env:" + apiKeyEnv + "}", "encoding": "none",
			},
			"headers": map[string]string{
				"X-Gateway-Key": token,
				"x-api-key":     "{env:" + upstreamKeyEnv + "}",
			},
			"models": catalog,
		}},
	})
	if err != nil {
		return nil, err
	}
	// Linux ограничивает длину одной переменной окружения 128 КиБ на страницах 4 КиБ.
	if opts.Model == "" && len(content) > 96<<10 {
		return nil, fmt.Errorf("каталог LiteLLM слишком большой; укажите модель через --litellm-model или CLAUDE_PROXY_LITELLM_MODEL")
	}
	return openCodeEnv(base, content, apiKeyEnv+"="+opts.APIKey, upstreamKeyEnv+"="+opts.UpstreamKey), nil
}

// Не внедряем из каталога произвольные строки (в частности шаблоны {env:...}
// или {file:...}) в конфигурацию OpenCode.
var liteLLMModelID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:@+/=-]{0,255}$`)

func discoverLiteLLMModels(ctx context.Context, baseURL, token, apiKey string) ([]config.OpenAIModel, error) {
	entries, err := fetchOpenCodeCatalog(ctx, baseURL, token, apiKey)
	if err != nil {
		return nil, err
	}
	models := make([]config.OpenAIModel, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !liteLLMModelID.MatchString(entry.ID) || seen[entry.ID] {
			continue
		}
		seen[entry.ID] = true
		models = append(models, config.OpenAIModel{Alias: entry.ID, Model: entry.ID})
	}
	if len(models) == 0 {
		return nil, fmt.Errorf("нет пригодных моделей")
	}
	return models, nil
}

func openCodeEnviron(ctx context.Context, base []string, cfg *config.Config, baseURL, token string) ([]string, error) {
	first, _ := cfg.Tokens.First()
	var models []config.OpenAIModel
	if target := cfg.OpenAIFor(first.Label); target != nil {
		for _, model := range target.Models {
			models = append(models, config.OpenAIModel{Alias: model.Alias})
		}
		if len(models) == 0 {
			models = []config.OpenAIModel{{Alias: target.Model}}
		}
	} else {
		var err error
		models, err = discoverOpenCodeModels(ctx, baseURL, token)
		if err != nil {
			return nil, err
		}
	}

	catalog := make(map[string]any, len(models))
	for _, model := range models {
		id := model.Model
		if id == "" {
			id = model.Alias
		}
		catalog[model.Alias] = map[string]any{
			"name": model.Alias, "modelID": id,
			"capabilities": map[string]bool{"tools": true},
		}
	}
	const provider = "claude-proxy"
	content, err := json.Marshal(map[string]any{
		"model":       provider + "/" + models[0].Alias,
		"small_model": provider + "/" + models[0].Alias,
		"providers": map[string]any{provider: map[string]any{
			"name":     "Claude Proxy",
			"package":  "@opencode/ai/providers/openai-compatible/responses",
			"settings": map[string]any{"baseURL": baseURL + "/v1", "apiKey": "local", "store": false},
			"headers":  map[string]string{"X-Gateway-Key": token},
			"body":     map[string]any{"store": false},
			"models":   catalog,
		}},
	})
	if err != nil {
		return nil, err
	}

	return openCodeEnv(base, content), nil
}

func openCodeEnv(base []string, content []byte, extra ...string) []string {
	const key = "OPENCODE_CONFIG_CONTENT"
	replace := map[string]bool{key: true}
	for _, kv := range extra {
		name, _, _ := strings.Cut(kv, "=")
		replace[name] = true
	}
	env := make([]string, 0, len(base)+len(extra)+1)
	for _, value := range base {
		name, _, _ := strings.Cut(value, "=")
		if !replace[name] {
			env = append(env, value)
		}
	}
	return append(append(env, extra...), key+"="+string(content))
}

func discoverOpenCodeModels(ctx context.Context, baseURL, token string) ([]config.OpenAIModel, error) {
	entries, err := fetchOpenCodeCatalog(ctx, baseURL, token, "")
	if err != nil {
		return nil, fmt.Errorf("каталог моделей OpenCode: %w", err)
	}
	models := make([]config.OpenAIModel, 0, len(entries))
	for _, entry := range entries {
		if entry.ID == "" {
			continue
		}
		alias := entry.DisplayName
		if alias == "" {
			alias = entry.ID
		}
		models = append(models, config.OpenAIModel{Alias: alias, Model: entry.ID})
	}
	if len(models) == 0 {
		return nil, fmt.Errorf("каталог моделей OpenCode пуст")
	}
	return models, nil
}

type openCodeCatalogEntry struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
}

func fetchOpenCodeCatalog(ctx context.Context, baseURL, token, apiKey string) ([]openCodeCatalogEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/models", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Gateway-Key", token)
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var catalog struct {
		Data []openCodeCatalogEntry `json:"data"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&catalog); err != nil {
		return nil, err
	}
	return catalog.Data, nil
}
