package server

import "net/http"

// llmPreset describes a vetted, production-ready LLM profile template that
// operators can apply in one click on the LLM settings page. Presets supply
// protocol, base URL, model ID, context/output limits, and per-role reasoning
// recommendations — never credentials.
type llmPreset struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Category           string            `json:"category"` // cloud | aggregator | local
	Format             string            `json:"format"`   // openai | anthropic | openai-responses
	BaseURL            string            `json:"base_url"`
	Model              string            `json:"model"`
	ContextWindowK     int               `json:"context_window_k"`
	MaxTokens          int               `json:"max_tokens"`
	MaxTokensField     string            `json:"max_tokens_field,omitempty"`
	ThinkingType       string            `json:"thinking_type,omitempty"`
	ReasoningEffort    string            `json:"reasoning_effort,omitempty"`
	Streaming          bool              `json:"streaming"`
	InputCostPer1MUSD  float64           `json:"input_cost_per_1m_usd,omitempty"`
	OutputCostPer1MUSD float64           `json:"output_cost_per_1m_usd,omitempty"`
	DocsURL            string            `json:"docs_url,omitempty"`
	Notes              string            `json:"notes,omitempty"`
	RoleEfforts        map[string]string `json:"role_efforts,omitempty"`
}

func defaultRoleEfforts() map[string]string {
	return map[string]string{
		"planner":               "high",
		"sast_auditor":          "high",
		"patch_engineer":        "high",
		"intel_analyst":         "high",
		"binary_triage_analyst": "medium",
		"worker":                "medium",
		"reporter":              "medium",
		"retester":              "medium",
	}
}

// llmPresetCatalog returns the curated set of cloud, aggregator, and local
// OpenAI/Anthropic-compatible presets tuned for ARTEX-Ultra and its AppSec
// analysis modules.
func llmPresetCatalog() []llmPreset {
	efforts := defaultRoleEfforts()
	return []llmPreset{
		{
			ID:                 "gemini-helium-official",
			Name:               "Google Gemini Helium (Official Gemini API)",
			Category:           "cloud",
			Format:             "openai",
			BaseURL:            "https://generativelanguage.googleapis.com/v1beta/openai",
			Model:              "gemini-helium",
			ContextWindowK:     1000,
			MaxTokens:          65536,
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  1.50,
			OutputCostPer1MUSD: 7.50,
			DocsURL:            "https://aistudio.google.com/docs/models/gemini-helium",
			Notes:              "Fast, cost-efficient Gemini model with a unified 1M-token window via Google's OpenAI-compatible Gemini API. Supports minimal/low/medium/high/xhigh reasoning effort; thinking tokens are billed as output.",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "gemini-4-neon-official",
			Name:               "Google Gemini 4 Neon (Official Gemini API)",
			Category:           "cloud",
			Format:             "openai",
			BaseURL:            "https://generativelanguage.googleapis.com/v1beta/openai",
			Model:              "gemini-4-neon",
			ContextWindowK:     1000,
			MaxTokens:          65536,
			ReasoningEffort:    "medium",
			Streaming:          true,
			InputCostPer1MUSD:  3.00,
			OutputCostPer1MUSD: 15.00,
			DocsURL:            "https://aistudio.google.com/docs/models/gemini-4-neon",
			Notes:              "Deep-reasoning Gemini 4 model via Google's OpenAI-compatible Gemini API (paid tier). Defaults to medium effort with a 65,536-token output cap so large multi-file audits never truncate JSON during extended thinking; escalate to high/xhigh on focused single-module reviews (do not use minimal).",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "gemini-4-carbon-official",
			Name:               "Google Gemini 4 Carbon (Official Gemini API)",
			Category:           "cloud",
			Format:             "openai",
			BaseURL:            "https://generativelanguage.googleapis.com/v1beta/openai",
			Model:              "gemini-4-carbon",
			ContextWindowK:     1000,
			MaxTokens:          32768,
			ReasoningEffort:    "medium",
			Streaming:          true,
			InputCostPer1MUSD:  4.00,
			OutputCostPer1MUSD: 20.00,
			DocsURL:            "https://aistudio.google.com/docs/models",
			Notes:              "Long-horizon Gemini 4 verification model for deep security audits via Google's OpenAI-compatible Gemini API (paid tier). Supports low/medium/high reasoning effort.",
			RoleEfforts:        efforts,
		},
		{
			ID:              "anthropic-claude-openrouter",
			Name:            "Anthropic Claude Sonnet (OpenRouter)",
			Category:        "aggregator",
			Format:          "openai",
			BaseURL:         "https://openrouter.ai/api/v1",
			Model:           "anthropic/claude-sonnet-4.6",
			ContextWindowK:  200,
			MaxTokens:       16384,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://openrouter.ai/anthropic/claude-sonnet-4.6",
			Notes:           "Routes Anthropic Claude through OpenRouter using a single OpenRouter API key for multi-model security benchmarks.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "openai-gpt-openrouter",
			Name:            "OpenAI Frontier (OpenRouter)",
			Category:        "aggregator",
			Format:          "openai",
			BaseURL:         "https://openrouter.ai/api/v1",
			Model:           "openai/gpt-5.2",
			ContextWindowK:  256,
			MaxTokens:       16384,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://openrouter.ai/openai",
			Notes:           "Routes OpenAI frontier reasoning models through OpenRouter using a single OpenRouter API key for side-by-side security evaluations.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-official",
			Name:            "DeepSeek-V4.1-Flash-1214 (Official API)",
			Category:        "cloud",
			Format:          "openai",
			BaseURL:         "https://api.deepseek.com/v1",
			Model:           "deepseek-v4.1-flash-1214",
			ContextWindowK:  1000,
			MaxTokens:       32768,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://api-docs.deepseek.com/",
			Notes:           "MIT-licensed sparse MoE (552B backbone, 8B/16B active) with 1M context window. Ideal default for SAST slicing, patch verification, and long-form threat-intel QA.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-openrouter",
			Name:            "DeepSeek-V4.1-Flash-1214 (OpenRouter)",
			Category:        "aggregator",
			Format:          "openai",
			BaseURL:         "https://openrouter.ai/api/v1",
			Model:           "deepseek/deepseek-v4.1-flash-1214",
			ContextWindowK:  1000,
			MaxTokens:       32768,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://openrouter.ai/deepseek/deepseek-v4.1-flash",
			Notes:           "Routes DeepSeek-V4.1-Flash-1214 through OpenRouter with unified billing and automatic upstream provider fallback.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-vllm",
			Name:            "DeepSeek-V4.1-Flash-1214 (Self-Hosted vLLM)",
			Category:        "local",
			Format:          "openai",
			BaseURL:         "http://127.0.0.1:8000/v1",
			Model:           "deepseek-ai/DeepSeek-V4.1-Flash-1214",
			ContextWindowK:  256,
			MaxTokens:       16384,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html",
			Notes:           "For air-gapped or private VPC vLLM deployments. Adjust ContextWindowK (up to 1000) to match --max-model-len.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-litellm",
			Name:            "DeepSeek-V4.1-Flash-1214 (LiteLLM Gateway)",
			Category:        "local",
			Format:          "openai",
			BaseURL:         "http://127.0.0.1:4000/v1",
			Model:           "deepseek-v4.1-flash-1214",
			ContextWindowK:  1000,
			MaxTokens:       32768,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://docs.litellm.ai/docs/simple_proxy",
			Notes:           "Routes through a local or enterprise LiteLLM proxy for centralized audit, rate limits, and multi-key failover.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-llamacpp",
			Name:            "DeepSeek-V4.1-Flash-1214 (llama.cpp / GGUF)",
			Category:        "local",
			Format:          "openai",
			BaseURL:         "http://127.0.0.1:8080/v1",
			Model:           "deepseek-v4.1-flash-1214",
			ContextWindowK:  128,
			MaxTokens:       16384,
			ReasoningEffort: "medium",
			Streaming:       true,
			DocsURL:         "https://unsloth.ai/docs/models/deepseek-v4.1-flash",
			Notes:           "For quantized GGUF deployments with Engram SSD offloading. Keep ContextWindowK aligned with -c.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "anthropic-claude-enterprise",
			Name:            "Anthropic Claude (Official API)",
			Category:        "cloud",
			Format:          "anthropic",
			BaseURL:         "https://api.anthropic.com",
			Model:           "claude-sonnet-4-6",
			ContextWindowK:  200,
			MaxTokens:       16384,
			ThinkingType:    "enabled",
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://docs.anthropic.com/",
			Notes:           "Native Anthropic Messages protocol with extended thinking support.",
			RoleEfforts:     efforts,
		},
		{
			ID:             "openai-enterprise",
			Name:           "OpenAI (Official API)",
			Category:       "cloud",
			Format:         "openai",
			BaseURL:        "https://api.openai.com/v1",
			Model:          "gpt-4o",
			ContextWindowK: 128,
			MaxTokens:      16384,
			MaxTokensField: "max_completion_tokens",
			Streaming:      true,
			DocsURL:        "https://platform.openai.com/docs",
			Notes:          "Caps max_tokens at 16,384 to avoid 400 errors on OpenAI-family endpoints.",
			RoleEfforts:    efforts,
		},
	}
}

// llmPresets serves the curated cloud, aggregator, and local model presets.
// GET /api/llm/presets
func (s *Server) llmPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": llmPresetCatalog()})
}
