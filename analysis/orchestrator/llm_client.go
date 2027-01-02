// Package orchestrator executes native Go multi-model source-code security
// audits with bounded concurrency, per-shard resumable checkpointing,
// transparent provider content-filter telemetry, on-disk grounding verification,
// and automatic incremental audit cache writeback.
package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultMaxTokens    = 65536
	defaultHTTPTimeout  = 10 * time.Minute
	maxResponseBodySize = 32 << 20 // 32 MiB ceiling for model JSON responses
)

// ModelSpec defines an OpenAI-compatible model endpoint, reasoning budget, and
// exact billing rates aligned with server/llm_presets.go.
type ModelSpec struct {
	Name                   string  `json:"name"`
	Provider               string  `json:"provider"` // gemini | deepseek | openrouter | local
	BaseURL                string  `json:"base_url"`
	ModelID                string  `json:"model_id"`
	APIKeyEnv              string  `json:"api_key_env,omitempty"`
	APIKey                 string  `json:"-"` // never serialized
	ReasoningEffort        string  `json:"reasoning_effort,omitempty"`
	MaxTokens              int     `json:"max_tokens,omitempty"`
	InputCostPer1M         float64 `json:"input_cost_per_1m_usd"`
	CacheHitCostPer1M      float64 `json:"cache_hit_cost_per_1m_usd,omitempty"`
	OutputCostPer1M        float64 `json:"output_cost_per_1m_usd"`
	SupportsPeakMultiplier bool    `json:"supports_peak_multiplier,omitempty"`
	AllowPrivateEndpoint   bool    `json:"allow_private_endpoint,omitempty"`
}

// DefaultModelCatalog returns the vetted 2027 model presets with exact
// provider endpoints, reasoning defaults, and pricing metadata.
func DefaultModelCatalog() map[string]ModelSpec {
	return map[string]ModelSpec{
		"gemini-helium": {
			Name:            "gemini-helium",
			Provider:        "gemini",
			BaseURL:         "https://generativelanguage.googleapis.com/v1beta/openai",
			ModelID:         "gemini-helium",
			APIKeyEnv:       "GEMINI_API_KEY",
			ReasoningEffort: "high",
			MaxTokens:       65536,
			InputCostPer1M:  1.50,
			OutputCostPer1M: 7.50,
		},
		"gemini-4-neon": {
			Name:            "gemini-4-neon",
			Provider:        "gemini",
			BaseURL:         "https://generativelanguage.googleapis.com/v1beta/openai",
			ModelID:         "gemini-4-neon",
			APIKeyEnv:       "GEMINI_API_KEY",
			ReasoningEffort: "medium", // medium avoids thinking-token JSON truncation on large shards
			MaxTokens:       65536,
			InputCostPer1M:  3.00,
			OutputCostPer1M: 15.00,
		},
		"gemini-4-carbon": {
			Name:            "gemini-4-carbon",
			Provider:        "gemini",
			BaseURL:         "https://generativelanguage.googleapis.com/v1beta/openai",
			ModelID:         "gemini-4-carbon",
			APIKeyEnv:       "GEMINI_API_KEY",
			ReasoningEffort: "medium",
			MaxTokens:       32768,
			InputCostPer1M:  4.00,
			OutputCostPer1M: 20.00,
		},
		"deepseek-flash": {
			Name:                   "deepseek-flash",
			Provider:               "deepseek",
			BaseURL:                "https://api.deepseek.com/v1",
			ModelID:                "deepseek-flash",
			APIKeyEnv:              "DEEPSEEK_API_KEY",
			ReasoningEffort:        "high",
			MaxTokens:              65536,
			InputCostPer1M:         0.15,
			CacheHitCostPer1M:      0.003,
			OutputCostPer1M:        0.60,
			SupportsPeakMultiplier: true,
		},
		"deepseek-v4-pro": {
			Name:                   "deepseek-v4-pro",
			Provider:               "deepseek",
			BaseURL:                "https://api.deepseek.com/v1",
			ModelID:                "deepseek-v4-pro",
			APIKeyEnv:              "DEEPSEEK_API_KEY",
			ReasoningEffort:        "high",
			MaxTokens:              65536,
			InputCostPer1M:         0.66,
			CacheHitCostPer1M:      0.022,
			OutputCostPer1M:        1.98,
			SupportsPeakMultiplier: true,
		},
		"anthropic/claude-sonnet-5.6": {
			Name:            "anthropic/claude-sonnet-5.6",
			Provider:        "openrouter",
			BaseURL:         "https://openrouter.ai/api/v1",
			ModelID:         "anthropic/claude-sonnet-5.6",
			APIKeyEnv:       "OPENROUTER_API_KEY",
			ReasoningEffort: "high",
			MaxTokens:       65536,
			InputCostPer1M:  2.00,
			OutputCostPer1M: 10.00,
		},
		"anthropic/claude-opus-5.6": {
			Name:            "anthropic/claude-opus-5.6",
			Provider:        "openrouter",
			BaseURL:         "https://openrouter.ai/api/v1",
			ModelID:         "anthropic/claude-opus-5.6",
			APIKeyEnv:       "OPENROUTER_API_KEY",
			ReasoningEffort: "high",
			MaxTokens:       65536,
			InputCostPer1M:  4.00,
			OutputCostPer1M: 20.00,
		},
		"openai/gpt-6.2-sol": {
			Name:            "openai/gpt-6.2-sol",
			Provider:        "openrouter",
			BaseURL:         "https://openrouter.ai/api/v1",
			ModelID:         "openai/gpt-6.2-sol",
			APIKeyEnv:       "OPENROUTER_API_KEY",
			ReasoningEffort: "high",
			MaxTokens:       65536,
			InputCostPer1M:  2.00,
			OutputCostPer1M: 10.00,
		},
		"openai/gpt-6.3-astra": {
			Name:            "openai/gpt-6.3-astra",
			Provider:        "openrouter",
			BaseURL:         "https://openrouter.ai/api/v1",
			ModelID:         "openai/gpt-6.3-astra",
			APIKeyEnv:       "OPENROUTER_API_KEY",
			ReasoningEffort: "high",
			MaxTokens:       65536,
			InputCostPer1M:  8.00,
			OutputCostPer1M: 40.00,
		},
	}
}

// ResolveModelSpec resolves a preset name or alias into a concrete ModelSpec.
func ResolveModelSpec(name string) (ModelSpec, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return ModelSpec{}, errors.New("model name is required")
	}
	aliases := map[string]string{
		"helium":         "gemini-helium",
		"neon":           "gemini-4-neon",
		"carbon":         "gemini-4-carbon",
		"flash":          "deepseek-flash",
		"deepseek":       "deepseek-flash",
		"deepseek-pro":   "deepseek-v4-pro",
		"sonnet":         "anthropic/claude-sonnet-5.6",
		"claude-sonnet":  "anthropic/claude-sonnet-5.6",
		"opus":           "anthropic/claude-opus-5.6",
		"claude-opus":    "anthropic/claude-opus-5.6",
		"gpt-6.2-sol":    "openai/gpt-6.2-sol",
		"gpt-6.3-astra":  "openai/gpt-6.3-astra",
		"deepseek-v4.1":  "deepseek-flash",
	}
	if mapped, ok := aliases[key]; ok {
		key = mapped
	}
	catalog := DefaultModelCatalog()
	if spec, ok := catalog[key]; ok {
		return spec, nil
	}
	return ModelSpec{}, fmt.Errorf("unknown model preset %q", name)
}

// ChatMessage is a standard OpenAI-compatible role/content message.
type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatRequest configures a single OpenAI-compatible chat completion call.
type ChatRequest struct {
	Model           ModelSpec     `json:"model"`
	Messages        []ChatMessage `json:"messages"`
	MaxTokens       int           `json:"max_tokens,omitempty"`
	ReasoningEffort string        `json:"reasoning_effort,omitempty"`
	JSONMode        bool          `json:"json_mode,omitempty"`
	Temperature     *float64      `json:"temperature,omitempty"`
}

// ChatUsage captures normalized token accounting across providers.
type ChatUsage struct {
	PromptTokens         int64 `json:"prompt_tokens"`
	PromptCacheHitTokens int64 `json:"prompt_cache_hit_tokens,omitempty"`
	CompletionTokens     int64 `json:"completion_tokens"`
	BilledOutputTokens   int64 `json:"billed_output_tokens"`
	ThinkingTokens       int64 `json:"thinking_tokens,omitempty"`
	TotalTokens          int64 `json:"total_tokens"`
}

// ChatResponse returns normalized completion output, billing, and filter telemetry.
type ChatResponse struct {
	Content          string    `json:"content"`
	FinishReason     string    `json:"finish_reason"`
	ProviderFiltered bool      `json:"provider_filtered"`
	Usage            ChatUsage `json:"usage"`
	CostUSD          float64   `json:"cost_usd"`
	LatencyMs        int64     `json:"latency_ms"`
}

// ChatCompleter abstracts LLM calls so both the audit orchestrator and the
// witness synthesizer can share one production client and clean test mocks.
type ChatCompleter interface {
	Complete(ctx context.Context, req ChatRequest) (*ChatResponse, error)
}

// OpenAICompatClient calls OpenAI-compatible chat completion endpoints with
// SSRF-safe egress dialing, cross-origin redirect blocking, and bounded retry
// on transient 429/5xx responses.
type OpenAICompatClient struct {
	Timeout    time.Duration
	MaxRetries int
	NowFunc    func() time.Time
}

// NewOpenAICompatClient constructs a production HTTP client for model calls.
func NewOpenAICompatClient() *OpenAICompatClient {
	return &OpenAICompatClient{
		Timeout:    defaultHTTPTimeout,
		MaxRetries: 2,
		NowFunc:    time.Now,
	}
}

type openAIRequestPayload struct {
	Model           string            `json:"model"`
	Messages        []ChatMessage     `json:"messages"`
	MaxTokens       int               `json:"max_tokens,omitempty"`
	ReasoningEffort string            `json:"reasoning_effort,omitempty"`
	ResponseFormat  map[string]string `json:"response_format,omitempty"`
	Temperature     *float64          `json:"temperature,omitempty"`
}

type openAIResponsePayload struct {
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content,omitempty"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens           int64 `json:"prompt_tokens"`
		PromptCacheHitTokens   int64 `json:"prompt_cache_hit_tokens"`
		PromptTokensDetails    struct {
			CachedTokens int64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionTokens        int64 `json:"completion_tokens"`
		TotalTokens             int64 `json:"total_tokens"`
		CompletionTokensDetails struct {
			ReasoningTokens int64 `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error,omitempty"`
}

// Complete sends a chat completion request to req.Model and returns normalized
// content, usage, cost, and transparent provider content-filter telemetry.
func (c *OpenAICompatClient) Complete(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	spec := req.Model
	baseURL := strings.TrimRight(strings.TrimSpace(spec.BaseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("model %q is missing base_url", spec.Name)
	}
	modelID := strings.TrimSpace(spec.ModelID)
	if modelID == "" {
		modelID = strings.TrimSpace(spec.Name)
	}
	if modelID == "" {
		return nil, errors.New("model_id is required")
	}

	apiKey := strings.TrimSpace(spec.APIKey)
	if apiKey == "" && strings.TrimSpace(spec.APIKeyEnv) != "" {
		apiKey = strings.TrimSpace(os.Getenv(strings.TrimSpace(spec.APIKeyEnv)))
	}
	if apiKey == "" && !strings.EqualFold(spec.Provider, "local") {
		return nil, fmt.Errorf("missing API key for model %q (set %s)", spec.Name, spec.APIKeyEnv)
	}

	endpoint := baseURL
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}

	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = spec.MaxTokens
	}
	if maxTokens <= 0 {
		maxTokens = defaultMaxTokens
	}
	effort := strings.TrimSpace(req.ReasoningEffort)
	if effort == "" {
		effort = strings.TrimSpace(spec.ReasoningEffort)
	}

	payload := openAIRequestPayload{
		Model:           modelID,
		Messages:        req.Messages,
		MaxTokens:       maxTokens,
		ReasoningEffort: effort,
		Temperature:     req.Temperature,
	}
	if req.JSONMode {
		payload.ResponseFormat = map[string]string{"type": "json_object"}
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal chat request: %w", err)
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	httpClient := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: safeSSRFDialContext(spec.AllowPrivateEndpoint),
		},
		CheckRedirect: blockCrossOriginRedirects,
	}

	maxRetries := c.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}

	start := time.Now()
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt*attempt) * 2 * time.Second
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, fmt.Errorf("build chat request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if apiKey != "" {
			httpReq.Header.Set("Authorization", "Bearer "+apiKey)
		}
		if strings.EqualFold(spec.Provider, "openrouter") {
			httpReq.Header.Set("HTTP-Referer", "https://github.com/Basrahtop/Artex-veritas")
			httpReq.Header.Set("X-Title", "Artex-veritas Security Auditor")
		}

		resp, err := httpClient.Do(httpReq)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, spec.Provider, truncateErr(string(respBody), 400))
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			// Check if the provider returned a structured content filter error body.
			if isProviderFilterReason(string(respBody)) {
				return &ChatResponse{
					FinishReason:     "content_filter",
					ProviderFiltered: true,
					CostUSD:          0,
					LatencyMs:        time.Since(start).Milliseconds(),
				}, nil
			}
			return nil, fmt.Errorf("HTTP %d from %s (%s): %s", resp.StatusCode, spec.Provider, modelID, truncateErr(string(respBody), 500))
		}

		var parsed openAIResponsePayload
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return nil, fmt.Errorf("decode %s response JSON: %w", modelID, err)
		}
		if parsed.Error != nil && parsed.Error.Message != "" {
			if isProviderFilterReason(parsed.Error.Message) {
				return &ChatResponse{
					FinishReason:     "content_filter",
					ProviderFiltered: true,
					CostUSD:          0,
					LatencyMs:        time.Since(start).Milliseconds(),
				}, nil
			}
			return nil, fmt.Errorf("provider error (%s): %s", modelID, parsed.Error.Message)
		}

		finishReason := ""
		content := ""
		if len(parsed.Choices) > 0 {
			finishReason = strings.TrimSpace(parsed.Choices[0].FinishReason)
			content = parsed.Choices[0].Message.Content
		}

		if isProviderFilterReason(finishReason) {
			return &ChatResponse{
				Content:          "",
				FinishReason:     finishReason,
				ProviderFiltered: true,
				CostUSD:          0,
				LatencyMs:        time.Since(start).Milliseconds(),
			}, nil
		}

		cacheHit := parsed.Usage.PromptCacheHitTokens
		if cacheHit == 0 && parsed.Usage.PromptTokensDetails.CachedTokens > 0 {
			cacheHit = parsed.Usage.PromptTokensDetails.CachedTokens
		}
		billedOutput := parsed.Usage.CompletionTokens
		if parsed.Usage.TotalTokens > parsed.Usage.PromptTokens {
			delta := parsed.Usage.TotalTokens - parsed.Usage.PromptTokens
			if delta > billedOutput {
				billedOutput = delta
			}
		}
		usage := ChatUsage{
			PromptTokens:         parsed.Usage.PromptTokens,
			PromptCacheHitTokens: cacheHit,
			CompletionTokens:     parsed.Usage.CompletionTokens,
			BilledOutputTokens:   billedOutput,
			ThinkingTokens:       parsed.Usage.CompletionTokensDetails.ReasoningTokens,
			TotalTokens:          parsed.Usage.TotalTokens,
		}

		nowFn := c.NowFunc
		if nowFn == nil {
			nowFn = time.Now
		}
		cost := EstimateCostUSD(spec, usage, nowFn().UTC())

		return &ChatResponse{
			Content:          content,
			FinishReason:     finishReason,
			ProviderFiltered: false,
			Usage:            usage,
			CostUSD:          cost,
			LatencyMs:        time.Since(start).Milliseconds(),
		}, nil
	}
	return nil, fmt.Errorf("model %s request failed after %d retries: %w", modelID, maxRetries, lastErr)
}

// isProviderFilterReason detects upstream safety/content-filter refusals such
// as Gemini's "content_filter: PROHIBITED_CONTENT" so Artex-veritas surfaces
// them transparently without retrying or attempting filter evasion.
func isProviderFilterReason(s string) bool {
	u := strings.ToUpper(strings.TrimSpace(s))
	if u == "" {
		return false
	}
	return strings.Contains(u, "CONTENT_FILTER") ||
		strings.Contains(u, "PROHIBITED_CONTENT") ||
		strings.Contains(u, "SAFETY_BLOCK") ||
		u == "SAFETY"
}

// EstimateCostUSD computes exact USD spend for a model call, honoring cache-hit
// pricing and DeepSeek's documented UTC weekday peak-hour 2x multiplier.
func EstimateCostUSD(spec ModelSpec, usage ChatUsage, atUTC time.Time) float64 {
	mult := 1.0
	if spec.SupportsPeakMultiplier && isDeepSeekPeakUTC(atUTC) {
		mult = 2.0
	}
	hitTokens := usage.PromptCacheHitTokens
	if hitTokens < 0 {
		hitTokens = 0
	}
	if hitTokens > usage.PromptTokens {
		hitTokens = usage.PromptTokens
	}
	missPromptTokens := usage.PromptTokens - hitTokens

	cacheRate := spec.CacheHitCostPer1M
	if cacheRate <= 0 {
		cacheRate = spec.InputCostPer1M
	}
	outTokens := usage.BilledOutputTokens
	if outTokens <= 0 {
		outTokens = usage.CompletionTokens
	}

	inCost := (float64(missPromptTokens)*spec.InputCostPer1M + float64(hitTokens)*cacheRate) / 1_000_000.0
	outCost := (float64(outTokens) * spec.OutputCostPer1M) / 1_000_000.0
	return round6((inCost + outCost) * mult)
}

// isDeepSeekPeakUTC matches DeepSeek's documented 2x peak windows:
// Monday-Friday 01:00-04:00 UTC and 06:00-10:00 UTC.
func isDeepSeekPeakUTC(t time.Time) bool {
	wd := t.UTC().Weekday()
	if wd == time.Saturday || wd == time.Sunday {
		return false
	}
	h := t.UTC().Hour()
	return (h >= 1 && h < 4) || (h >= 6 && h < 10)
}

func round6(v float64) float64 {
	return math.Round(v*1_000_000) / 1_000_000
}

func truncateErr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func allowPrivateEgressEnv() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_EGRESS")), "true")
}

func isBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		if ip4[0] == 0 {
			return true
		}
	}
	return false
}

func safeSSRFDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   20 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
		}
		if allowPrivate || allowPrivateEgressEnv() {
			return dialer.DialContext(ctx, network, addr)
		}
		if ip := net.ParseIP(host); ip != nil {
			if isBlockedSSRFIP(ip) {
				return nil, fmt.Errorf("blocked SSRF destination IP %s", ip.String())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		for _, ipAddr := range ips {
			if isBlockedSSRFIP(ipAddr.IP) {
				return nil, fmt.Errorf("blocked SSRF destination %q resolved to private/internal IP %s", host, ipAddr.IP.String())
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
}

func blockCrossOriginRedirects(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) >= 5 {
		return fmt.Errorf("stopped after %d redirects", len(via))
	}
	if !sameOriginURL(via[0].URL, req.URL) {
		return fmt.Errorf("blocked cross-origin redirect from %s to %s", via[0].URL.Host, req.URL.Host)
	}
	return nil
}

func sameOriginURL(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		port(a) == port(b)
}
