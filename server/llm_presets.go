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
			ID:                 "anthropic-claude-openrouter",
			Name:               "Anthropic Claude Sonnet 5.6 (OpenRouter)",
			Category:           "aggregator",
			Format:             "openai",
			BaseURL:            "https://openrouter.ai/api/v1",
			Model:              "anthropic/claude-sonnet-5.6",
			ContextWindowK:     1000,
			MaxTokens:          65536,
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  2.00,
			OutputCostPer1MUSD: 10.00,
			DocsURL:            "https://openrouter.ai/anthropic/claude-sonnet-5.6",
			Notes:              "Helium-class Anthropic coding & security auditing model (1M context) routed via OpenRouter with a single OpenRouter API key.",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "anthropic-claude-opus-openrouter",
			Name:               "Anthropic Claude Opus 5.6 (OpenRouter)",
			Category:           "aggregator",
			Format:             "openai",
			BaseURL:            "https://openrouter.ai/api/v1",
			Model:              "anthropic/claude-opus-5.6",
			ContextWindowK:     1000,
			MaxTokens:          65536,
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  4.00,
			OutputCostPer1MUSD: 20.00,
			DocsURL:            "https://openrouter.ai/anthropic/claude-opus-5.6",
			Notes:              "Neon/Carbon-class flagship Anthropic reasoning model (1M context) routed via OpenRouter for deep security audits and patch synthesis.",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "openai-gpt-openrouter",
			Name:               "OpenAI GPT-6.2 Sol (OpenRouter)",
			Category:           "aggregator",
			Format:             "openai",
			BaseURL:            "https://openrouter.ai/api/v1",
			Model:              "openai/gpt-6.2-sol",
			ContextWindowK:     1050,
			MaxTokens:          65536,
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  2.00,
			OutputCostPer1MUSD: 10.00,
			DocsURL:            "https://openrouter.ai/openai/gpt-6.2-sol",
			Notes:              "Helium-class OpenAI workhorse coding & agentic auditing model (1.05M context) routed via OpenRouter.",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "openai-gpt-astra-openrouter",
			Name:               "OpenAI GPT-6.3 Astra (OpenRouter)",
			Category:           "aggregator",
			Format:             "openai",
			BaseURL:            "https://openrouter.ai/api/v1",
			Model:              "openai/gpt-6.3-astra",
			ContextWindowK:     1050,
			MaxTokens:          65536,
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  8.00,
			OutputCostPer1MUSD: 40.00,
			DocsURL:            "https://openrouter.ai/openai/gpt-6.3-astra",
			Notes:              "Flagship OpenAI deep-reasoning model (1.05M context; standard rates apply up to 272K input tokens per request) routed via OpenRouter.",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "deepseek-v4.1-flash-official",
			Name:               "DeepSeek-V4.1-Flash-1214 (Official API)",
			Category:           "cloud",
			Format:             "openai",
			BaseURL:            "https://api.deepseek.com/v1",
			Model:              "deepseek-flash",
			ContextWindowK:     1000,
			MaxTokens:          65536,
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  0.15,
			OutputCostPer1MUSD: 0.60,
			DocsURL:            "https://api-docs.deepseek.com/quick_start/pricing/",
			Notes:              "Live official DeepSeek API model ID `deepseek-flash` (DeepSeek-V4.1-Flash-1214, 1M context, 384K max output). Off-peak rates: $0.15/$0.60 per 1M ($0.003 cache hit); weekday peak (01:00-04:00 & 06:00-10:00 UTC) doubles to $0.30/$1.20.",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "deepseek-v4-pro-official",
			Name:               "DeepSeek-V4-Pro (Official API)",
			Category:           "cloud",
			Format:             "openai",
			BaseURL:            "https://api.deepseek.com/v1",
			Model:              "deepseek-v4-pro",
			ContextWindowK:     1000,
			MaxTokens:          65536,
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  0.66,
			OutputCostPer1MUSD: 1.98,
			DocsURL:            "https://api-docs.deepseek.com/quick_start/pricing/",
			Notes:              "Flagship DeepSeek V4 Pro reasoning model via official API (`deepseek-v4-pro`, 1M context, 384K max output). Off-peak rates: $0.66/$1.98 per 1M ($0.022 cache hit); weekday peak doubles to $1.32/$3.96.",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "deepseek-v4.1-flash-openrouter",
			Name:               "DeepSeek-V4.1-Flash-1214 (OpenRouter)",
			Category:           "aggregator",
			Format:             "openai",
			BaseURL:            "https://openrouter.ai/api/v1",
			Model:              "deepseek/deepseek-v4.1-flash-1214",
			ContextWindowK:     1000,
			MaxTokens:          65536,
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  0.30,
			OutputCostPer1MUSD: 1.20,
			DocsURL:            "https://openrouter.ai/deepseek/deepseek-v4.1-flash",
			Notes:              "Routes DeepSeek-V4.1-Flash-1214 through OpenRouter with unified billing and automatic upstream provider fallback.",
			RoleEfforts:        efforts,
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
			Model:           "deepseek-flash",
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
			ID:                 "anthropic-claude-enterprise",
			Name:               "Anthropic Claude Sonnet 5.6 (Official API)",
			Category:           "cloud",
			Format:             "anthropic",
			BaseURL:            "https://api.anthropic.com",
			Model:              "claude-sonnet-5-6",
			ContextWindowK:     1000,
			MaxTokens:          65536,
			ThinkingType:       "enabled",
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  2.00,
			OutputCostPer1MUSD: 10.00,
			DocsURL:            "https://docs.anthropic.com/",
			Notes:              "Native Anthropic Messages protocol with extended thinking support and 1M-token context window.",
			RoleEfforts:        efforts,
		},
		{
			ID:                 "openai-enterprise",
			Name:               "OpenAI GPT-6.2 Sol (Official API)",
			Category:           "cloud",
			Format:             "openai",
			BaseURL:            "https://api.openai.com/v1",
			Model:              "gpt-6.2-sol",
			ContextWindowK:     1050,
			MaxTokens:          65536,
			MaxTokensField:     "max_completion_tokens",
			ReasoningEffort:    "high",
			Streaming:          true,
			InputCostPer1MUSD:  2.00,
			OutputCostPer1MUSD: 10.00,
			DocsURL:            "https://platform.openai.com/docs",
			Notes:              "Direct OpenAI API profile for GPT-6.2 Sol (1.05M context) using max_completion_tokens.",
			RoleEfforts:        efforts,
		},
	}
}

// llmPresets serves the curated cloud, aggregator, and local model presets.
// GET /api/llm/presets
func (s *Server) llmPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": llmPresetCatalog()})
}
