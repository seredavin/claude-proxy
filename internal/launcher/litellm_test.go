package launcher

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seredavin/claude-proxy/internal/config"
)

// Минимальный клиент читает конфигурацию и окружение, которые получит OpenCode.
func requestLiteLLM(out string) int {
	var conf struct {
		Model     string
		Providers map[string]struct {
			Package  string
			Settings map[string]string
			Headers  map[string]string
			Models   map[string]map[string]any
		}
	}
	success := func() error {
		if !slices.Equal(os.Args[1:], []string{"--standalone", "run", "hello"}) {
			return fmt.Errorf("неверные аргументы OpenCode: %v", os.Args[1:])
		}
		if err := json.Unmarshal([]byte(os.Getenv("OPENCODE_CONFIG_CONTENT")), &conf); err != nil {
			return err
		}
		provider, model, _ := strings.Cut(conf.Model, "/")
		p := conf.Providers[provider]
		if p.Package != "@opencode/ai/providers/openai-compatible" || p.Models[model]["modelID"] != "team/coder" {
			return fmt.Errorf("неверные настройки провайдера LiteLLM")
		}
		if model != "coder" && (model != "team/coder" || len(p.Models) != 2 || p.Models["other-model"]["modelID"] != "other-model") {
			return fmt.Errorf("неверный каталог моделей LiteLLM")
		}
		resolve := func(s string) string {
			if strings.HasPrefix(s, "{env:") && strings.HasSuffix(s, "}") {
				return os.Getenv(s[5 : len(s)-1])
			}
			return s
		}
		req, err := http.NewRequest(http.MethodPost, p.Settings["baseURL"]+"/chat/completions",
			strings.NewReader(`{"model":"team/coder","messages":[{"role":"user","content":"vpn.corp.local"}]}`))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+resolve(p.Settings["apiKey"]))
		req.Header.Set("Content-Type", "application/json")
		for name, val := range p.Headers {
			req.Header.Set(name, resolve(val))
		}
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "vpn.corp.local") {
			return fmt.Errorf("ожидался демаскированный ответ, HTTP %d: %s (%v)", resp.StatusCode, body, err)
		}
		return nil
	}
	if err := success(); err != nil {
		_ = os.WriteFile(out, []byte(err.Error()), 0o600)
		return 2
	}
	_ = os.WriteFile(out, []byte("ok"), 0o600)
	return 0
}

func TestRunOpenCodeLiteLLMOverHTTP(t *testing.T) {
	for _, model := range []string{"team/coder", ""} {
		name := "каталог"
		if model != "" {
			name = "явная модель"
		}
		t.Run(name, func(t *testing.T) { testRunOpenCodeLiteLLMOverHTTP(t, model) })
	}
}

func testRunOpenCodeLiteLLMOverHTTP(t *testing.T, model string) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gateway/v1/models" {
			if model != "" || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer lite-key" ||
				r.Header.Get("x-api-key") != "" || r.Header.Get("X-Gateway-Key") != "" {
				t.Error("неверный запрос каталога LiteLLM")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":[{"id":""},{"id":"team/coder"},{"id":"team/coder"},{"id":"{file:secret}"},{"id":"other-model"}]}`)
			return
		}
		if r.URL.Path != "/gateway/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer lite-key" ||
			r.Header.Get("x-api-key") != "provider-key" || r.Header.Get("X-Gateway-Key") != "" {
			t.Error("неверный запрос к LiteLLM: проверьте маршрут и два ключа")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body struct {
			Model    string
			Messages []struct{ Content string }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Model != "team/coder" || len(body.Messages) != 1 ||
			body.Messages[0].Content == "" || strings.Contains(body.Messages[0].Content, "vpn.corp.local") {
			t.Error("LiteLLM должен получить замаскированный запрос")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"content": body.Messages[0].Content})
	}))
	defer upstream.Close()
	dir := t.TempDir()
	maskRules := filepath.Join(dir, "mask.rules")
	if err := os.WriteFile(maskRules, []byte("host *.corp.local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := config.Defaults()
	raw.Listen, raw.TLS = "127.0.0.1:0", string(config.TLSNone)
	raw.Upstream, raw.Tokens, raw.MaskRules = upstream.URL+"/gateway", "local:local-token", maskRules
	raw.AllowHTTPUpstream = true
	cfg, err := config.Resolve(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "result")
	code, err := Run(context.Background(), Options{
		Config: cfg, Logger: discardLogger(), Token: "local-token", OpenCode: true,
		LiteLLM:    &LiteLLMOptions{Model: model, APIKey: "lite-key", UpstreamKey: "provider-key"},
		ClaudePath: os.Args[0], ClaudeArgs: []string{"run", "hello"},
		Environ: helperEnv("litellm", out, "OPENCODE_CONFIG_CONTENT=stale", "LITELLM_API_KEY=stale", "CORP_LLM_API_KEY=stale"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result := waitFile(t, out); code != 0 || result != "ok" {
		t.Fatalf("Run: код %d, результат %q", code, result)
	}
}

func TestLiteLLMCatalogErrors(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusFound, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/models" {
					t.Error("запрос каталога не должен следовать редиректу")
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"data":[]}`)
			}))
			defer upstream.Close()
			_, err := liteLLMEnviron(context.Background(), nil, LiteLLMOptions{APIKey: "lite-key"}, upstream.URL, "local-token")
			if err == nil || !strings.Contains(err.Error(), "--litellm-model") ||
				(status != http.StatusOK && !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", status))) {
				t.Fatalf("неверная диагностика: %v", err)
			}
		})
	}
}
