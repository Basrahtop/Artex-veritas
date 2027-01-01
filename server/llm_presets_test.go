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
	var hasDeepSeekOfficial, hasDeepSeekPro, hasOpenRouter, hasClaudeSonnet, hasClaudeOpus, hasGPTSol, hasGPTAstra, hasLocal, hasGeminiHelium, hasGeminiNeon, hasGeminiCarbon bool
	for _, p := range body.Presets {
		if p.ID == "" || p.Name == "" || p.BaseURL == "" || p.Model == "" {
			t.Fatalf("incomplete preset: %+v", p)
		}
		if seenIDs[p.ID] {
			t.Fatalf("duplicate preset id: %s", p.ID)
		}
		seenIDs[p.ID] = true
		seenCategories[p.Category] = true
		if p.ContextWindowK < 32 || p.ContextWindowK > 2000 {
			t.Fatalf("preset %s context window %d out of [32, 2000]", p.ID, p.ContextWindowK)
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
			if p.Model != "deepseek-flash" || p.ContextWindowK != 1000 || p.InputCostPer1MUSD <= 0 {
				t.Fatalf("unexpected deepseek flash official preset: %+v", p)
			}
		case "deepseek-v4-pro-official":
			hasDeepSeekPro = true
			if p.Model != "deepseek-v4-pro" || p.ContextWindowK != 1000 || p.InputCostPer1MUSD <= 0 {
				t.Fatalf("unexpected deepseek v4 pro official preset: %+v", p)
			}
		case "anthropic-claude-openrouter":
			hasClaudeSonnet = true
			if p.Model != "anthropic/claude-sonnet-5.6" || p.InputCostPer1MUSD <= 0 {
				t.Fatalf("unexpected claude sonnet 5.6 preset: %+v", p)
			}
		case "anthropic-claude-opus-openrouter":
			hasClaudeOpus = true
			if p.Model != "anthropic/claude-opus-5.6" || p.InputCostPer1MUSD <= 0 {
				t.Fatalf("unexpected claude opus 5.6 preset: %+v", p)
			}
		case "openai-gpt-openrouter":
			hasGPTSol = true
			if p.Model != "openai/gpt-6.2-sol" || p.InputCostPer1MUSD <= 0 {
				t.Fatalf("unexpected gpt-6.2-sol preset: %+v", p)
			}
		case "openai-gpt-astra-openrouter":
			hasGPTAstra = true
			if p.Model != "openai/gpt-6.3-astra" || p.InputCostPer1MUSD <= 0 {
				t.Fatalf("unexpected gpt-6.3-astra preset: %+v", p)
			}
		case "deepseek-v4.1-flash-openrouter":
			hasOpenRouter = true
		case "deepseek-v4.1-flash-vllm":
			hasLocal = true
		}
	}
	if !hasDeepSeekOfficial || !hasDeepSeekPro || !hasOpenRouter || !hasClaudeSonnet || !hasClaudeOpus || !hasGPTSol || !hasGPTAstra || !hasLocal || !hasGeminiHelium || !hasGeminiNeon || !hasGeminiCarbon {
		t.Fatalf("missing required presets: deepseek=%v deepseekPro=%v openrouter=%v sonnet=%v opus=%v sol=%v astra=%v local=%v helium=%v neon=%v carbon=%v",
			hasDeepSeekOfficial, hasDeepSeekPro, hasOpenRouter, hasClaudeSonnet, hasClaudeOpus, hasGPTSol, hasGPTAstra, hasLocal, hasGeminiHelium, hasGeminiNeon, hasGeminiCarbon)
	}
	for _, cat := range []string{"cloud", "aggregator", "local"} {
		if !seenCategories[cat] {
			t.Fatalf("missing preset category %q", cat)
		}
	}
}
