package mask

import (
	"maps"
	"slices"
)

var chatTextFields = [...]string{"content", "reasoning_content", "reasoning", "refusal"}

type chatTail struct {
	meta   map[string]any
	fields map[string]string
}

// rewriteChatDeltas keeps independent tails for each choice and text field.
func (st *Stream) rewriteChatDeltas(obj map[string]any, choices []any) {
	type rewrittenText struct {
		delta        map[string]any
		field, value string
	}
	var rewritten []rewrittenText
	for _, value := range choices {
		choice, _ := value.(map[string]any)
		idx, ok := blockIndex(choice)
		if !ok {
			continue
		}
		delta, _ := choice["delta"].(map[string]any)
		reason, _ := choice["finish_reason"].(string)
		pending := st.chatHeld[idx]
		for _, field := range chatTextFields {
			text, ok := delta[field].(string)
			if !ok {
				continue
			}
			if pending != nil {
				text = pending.fields[field] + text
				delete(pending.fields, field)
			}
			if reason == "" {
				if tail := st.s.heldTail(text); tail != "" {
					if pending == nil {
						pending = &chatTail{meta: make(map[string]any), fields: make(map[string]string)}
						for _, key := range []string{"id", "object", "created", "model", "system_fingerprint", "service_tier"} {
							if v, ok := obj[key]; ok {
								pending.meta[key] = v
							}
						}
						if st.chatHeld == nil {
							st.chatHeld = make(map[int64]*chatTail)
						}
						st.chatHeld[idx] = pending
					}
					pending.fields[field] = tail
					text = text[:len(text)-len(tail)]
				}
			}
			out, n := st.s.unmaskText(text, nil)
			st.count(n)
			// The generic walk handles other fields, but must not unmask the
			// same text twice (including any literal metatokens in the output).
			delete(delta, field)
			rewritten = append(rewritten, rewrittenText{delta, field, out})
		}
		if reason != "" {
			st.flushChatDelta(idx)
		} else if pending != nil && len(pending.fields) == 0 {
			delete(st.chatHeld, idx)
		}
	}
	st.unmaskEvent(obj)
	for _, text := range rewritten {
		text.delta[text.field] = text.value
	}
}

func (st *Stream) flushChatDelta(idx int64) {
	pending := st.chatHeld[idx]
	delete(st.chatHeld, idx)
	if pending == nil || len(pending.fields) == 0 {
		return
	}
	delta := make(map[string]any, len(pending.fields))
	for field, text := range pending.fields {
		out, n := st.s.unmaskText(text, nil)
		st.count(n)
		delta[field] = out
	}
	event := pending.meta
	event["choices"] = []map[string]any{{"index": idx, "delta": delta, "finish_reason": nil}}
	if encoded, err := encode(event); err == nil {
		st.writeLines([]string{"data: " + string(encoded)})
	}
}

func (st *Stream) flushChatDeltas() {
	for _, idx := range slices.Sorted(maps.Keys(st.chatHeld)) {
		st.flushChatDelta(idx)
	}
}
