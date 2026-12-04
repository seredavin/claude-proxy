package mask

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

func chatEvent(choices ...string) string {
	return `data: {"id":"test","object":"chat.completion.chunk","choices":[` + strings.Join(choices, ",") + "]}\n\n"
}

func chatChoice(idx int, field, text string) string {
	return fmt.Sprintf(`{"index":%d,"delta":{%q:%q},"finish_reason":null}`, idx, field, text)
}

func TestChatStreamUnmasksSplitTags(t *testing.T) {
	s := newTagSession(t, "secret test-value", testKey(t))
	tag, _ := maskString(t, s, "test-value")
	a, b := tag[:9], tag[9:]
	malformed := "<<m:secret:INVALID>>"
	input := chatEvent(chatChoice(0, "content", "before "+a), chatChoice(1, "content", a)) +
		chatEvent(chatChoice(0, "reasoning_content", a), chatChoice(1, "content", b)) +
		chatEvent(chatChoice(0, "content", b+" "+malformed), chatChoice(0, "reasoning_content", b)) +
		"data: [DONE]\n\n"
	st := s.UnmaskStream(io.NopCloser(strings.NewReader(input)))
	out := readAll(t, st)
	var content, reasoning, other strings.Builder
	for _, line := range strings.Split(out, "\n") {
		payload, ok := strings.CutPrefix(line, "data: ")
		if !ok || payload == "[DONE]" {
			continue
		}
		var chunk struct {
			Choices []struct {
				Index int
				Delta map[string]string
			}
		}
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			t.Fatal(err)
		}
		for _, c := range chunk.Choices {
			if c.Index == 0 {
				content.WriteString(c.Delta["content"])
				reasoning.WriteString(c.Delta["reasoning_content"])
			} else {
				other.WriteString(c.Delta["content"])
			}
		}
	}
	if content.String() != "before test-value "+malformed || reasoning.String() != "test-value" || other.String() != "test-value" {
		t.Fatalf("content=%q reasoning=%q choice1=%q", content.String(), reasoning.String(), other.String())
	}
	if stats := st.Stats(); stats.Unmasked != 3 || stats.Errors != 0 || !strings.HasSuffix(out, "data: [DONE]\n\n") {
		t.Fatalf("stats=%+v output=%q", stats, out)
	}
}

func TestChatStreamFlushesIncompleteTag(t *testing.T) {
	for name, end := range map[string]string{
		"finish": chatEvent(`{"index":0,"delta":{},"finish_reason":"stop"}`),
		"done":   "data: [DONE]\n\n",
		"EOF":    "",
	} {
		t.Run(name, func(t *testing.T) {
			s := newTagSession(t, "", testKey(t))
			prefix := "<<m:secret:ab"
			st := s.UnmaskStream(io.NopCloser(strings.NewReader(chatEvent(chatChoice(0, "content", prefix)) + end)))
			out := readAll(t, st)
			// A separate delta must carry the tail before the terminal event.
			want := `"content":"` + prefix + `"`
			terminal := "data: [DONE]"
			if name == "finish" {
				terminal = `"finish_reason":"stop"`
			}
			if strings.Count(out, want) != 1 || (end != "" && strings.Index(out, terminal) < strings.Index(out, want)) || st.Stats().Errors != 0 {
				t.Fatalf("stats=%+v output=%q", st.Stats(), out)
			}
		})
	}
}
