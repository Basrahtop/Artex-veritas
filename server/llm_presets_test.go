package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLLMPresetsCatalog(t *testing.T) {
	rec := httptest.NewRecorder()
	(&Server{}).llmPresets(rec, httptest.NewRequest(http.MethodGet, "/api/llm/presets", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body struct {
		Presets []llmPreset `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(body.Presets) < 5 {
		t.Fatalf("expected >= 5 presets, got %d", len(body.Presets))
	}
	seenIDs := map[string]bool{}
	seenCategories := map[string]bool{}
	var hasDeepSeekOfficial, hasOpenRouter, hasLocal, hasGeminiHelium, hasGeminiNeon, hasGeminiCarbon bool
	for _, p := range body.Presets {
		if p.ID == "" || p.Name == "" || p.BaseURL == "" || p.Model == "" {
			t.Fatalf("incomplete preset: %+v", p)
		}
		if seenIDs[p.ID] {
			t.Fatalf("duplicate preset id: %s", p.ID)
		}
		seenIDs[p.ID] = true
		seenCategories[p.Category] = true
		if p.ContextWindowK < 32 || p.ContextWindowK > 1000 {
			t.Fatalf("preset %s context window %d out of [32, 1000]", p.ID, p.ContextWindowK)
		}
		switch p.ID {
		case "gemini-helium-official":
			hasGeminiHelium = true
			if p.Model != "gemini-helium" || p.BaseURL != "https://generativelanguage.googleapis.com/v1beta/openai" {
				t.Fatalf("unexpected gemini helium preset: %+v", p)
			}
			if p.InputCostPer1MUSD <= 0 || p.OutputCostPer1MUSD <= 0 {
				t.Fatalf("expected positive pricing for gemini helium: %+v", p)
			}
		case "gemini-4-neon-official":
			hasGeminiNeon = true
			if p.Model != "gemini-4-neon" || p.ReasoningEffort != "medium" || p.MaxTokens != 65536 {
				t.Fatalf("unexpected gemini neon preset: %+v", p)
			}
			if p.InputCostPer1MUSD <= 0 || p.OutputCostPer1MUSD <= 0 {
				t.Fatalf("expected positive pricing for gemini neon: %+v", p)
			}
		case "gemini-4-carbon-official":
			hasGeminiCarbon = true
			if p.Model != "gemini-4-carbon" || p.ReasoningEffort == "minimal" {
				t.Fatalf("unexpected gemini carbon preset: %+v", p)
			}
		case "deepseek-v4.1-flash-official":
			hasDeepSeekOfficial = true
			if p.ContextWindowK != 1000 {
				t.Fatalf("deepseek official context = %d, want 1000", p.ContextWindowK)
			}
		case "deepseek-v4.1-flash-openrouter":
			hasOpenRouter = true
		case "deepseek-v4.1-flash-vllm":
			hasLocal = true
		}
	}
	if !hasDeepSeekOfficial || !hasOpenRouter || !hasLocal || !hasGeminiHelium || !hasGeminiNeon || !hasGeminiCarbon {
		t.Fatalf("missing required presets: deepseek=%v openrouter=%v local=%v helium=%v neon=%v carbon=%v",
			hasDeepSeekOfficial, hasOpenRouter, hasLocal, hasGeminiHelium, hasGeminiNeon, hasGeminiCarbon)
	}
	for _, cat := range []string{"cloud", "aggregator", "local"} {
		if !seenCategories[cat] {
			t.Fatalf("missing preset category %q", cat)
		}
	}
}
