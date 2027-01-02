package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/analysis/cache"
	"github.com/Autumn-27/artex/analysis/orchestrator"
	"github.com/Autumn-27/artex/analysis/pipeline"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

type orchestrateStartRequest struct {
	ProjectName  string   `json:"project_name"`
	RepoURL      string   `json:"repo_url"`
	RepoDir      string   `json:"repo_dir"`
	GitRef       string   `json:"git_ref"`
	Models       []string `json:"models"`
	Mode         string   `json:"mode"`   // incremental | benchmark
	Trials       int      `json:"trials"` // 1..3
	WitnessAll   *bool    `json:"witness_all"`
	WitnessModel string   `json:"witness_model"`
	Concurrency  int      `json:"concurrency"`
	TokenEnvVar  string   `json:"token_env_var"`
}

// orchMemStore retains live run snapshots across async background goroutines
// and complements PostgreSQL persistence in audit_orchestration_runs.
var (
	orchMemMu   sync.RWMutex
	orchMemRuns = map[string]*db.OrchestrationRunRecord{}
)

func (s *Server) registerOrchestrationRoutes(mux *http.ServeMux) {
	// Primary /api/v1/security/analysis/orchestrate endpoints
	mux.HandleFunc("POST /api/v1/security/analysis/orchestrate", s.analysisStartOrchestration)
	mux.HandleFunc("GET /api/v1/security/analysis/orchestrate", s.analysisListOrchestrations)
	mux.HandleFunc("GET /api/v1/security/analysis/orchestrate/{id}", s.analysisGetOrchestration)
	mux.HandleFunc("POST /api/v1/security/analysis/orchestrate/{id}/resume", s.analysisResumeOrchestration)

	// Convenience aliases under /api/analysis/orchestrate (also admin-gated in rbac.go)
	mux.HandleFunc("POST /api/analysis/orchestrate", s.analysisStartOrchestration)
	mux.HandleFunc("GET /api/analysis/orchestrate", s.analysisListOrchestrations)
	mux.HandleFunc("GET /api/analysis/orchestrate/{id}", s.analysisGetOrchestration)
	mux.HandleFunc("POST /api/analysis/orchestrate/{id}/resume", s.analysisResumeOrchestration)
}

func (s *Server) analysisStartOrchestration(w http.ResponseWriter, r *http.Request) {
	var req orchestrateStartRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	rec, pipeReq, statusCode, err := s.prepareOrchestrationRun(req, securityActor(r), false, "")
	if err != nil {
		writeErr(w, statusCode, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "orchestrate", "start_run", map[string]any{
		"run_id":      rec.RunID,
		"source_type": rec.SourceType,
		"mode":        rec.Mode,
		"trials":      rec.TrialCount,
		"witness_all": rec.WitnessAll,
		"models":      rec.Models,
	})
	s.launchOrchestrationAsync(rec, pipeReq)
	writeJSON(w, http.StatusAccepted, rec)
}

func (s *Server) analysisListOrchestrations(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	if s.m != nil && s.m.pg != nil {
		runs, err := s.m.pg.ListOrchestrationRuns(limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
		return
	}
	orchMemMu.RLock()
	runs := make([]db.OrchestrationRunRecord, 0, len(orchMemRuns))
	for _, rec := range orchMemRuns {
		runs = append(runs, *rec)
	}
	orchMemMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) analysisGetOrchestration(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.PathValue("id"))
	if runID == "" {
		writeErr(w, http.StatusBadRequest, "run id is required")
		return
	}
	rec, err := s.loadOrchestrationRecord(runID)
	if err != nil {
		if errors.Is(err, db.ErrAnalysisNotFound) {
			writeErr(w, http.StatusNotFound, "orchestration run not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) analysisResumeOrchestration(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.PathValue("id"))
	if runID == "" {
		writeErr(w, http.StatusBadRequest, "run id is required")
		return
	}
	existing, err := s.loadOrchestrationRecord(runID)
	if err != nil {
		if errors.Is(err, db.ErrAnalysisNotFound) {
			writeErr(w, http.StatusNotFound, "orchestration run not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if existing.Status == "running" {
		writeErr(w, http.StatusConflict, "orchestration run is already running")
		return
	}

	witnessAll := existing.WitnessAll
	req := orchestrateStartRequest{
		ProjectName: existing.ProjectName,
		GitRef:      existing.GitRef,
		Models:      existing.Models,
		Mode:        existing.Mode,
		Trials:      existing.TrialCount,
		WitnessAll:  &witnessAll,
	}
	if existing.SourceType == "git" {
		req.RepoURL = existing.RepoSource
	} else {
		req.RepoDir = existing.RepoSource
	}

	rec, pipeReq, statusCode, prepErr := s.prepareOrchestrationRun(req, securityActor(r), true, existing.RunID)
	if prepErr != nil {
		writeErr(w, statusCode, prepErr.Error())
		return
	}
	rec.CheckpointDir = existing.CheckpointDir
	pipeReq.CheckpointDir = existing.CheckpointDir
	pipeReq.Resume = true

	s.auditAnalysisEvent(r, "orchestrate", "resume_run", map[string]any{"run_id": rec.RunID})
	s.launchOrchestrationAsync(rec, pipeReq)
	writeJSON(w, http.StatusAccepted, rec)
}

func (s *Server) prepareOrchestrationRun(
	req orchestrateStartRequest,
	actor string,
	isResume bool,
	existingRunID string,
) (*db.OrchestrationRunRecord, pipeline.Request, int, error) {
	witnessAll := true
	if req.WitnessAll != nil {
		witnessAll = *req.WitnessAll
	}
	if witnessAll && !witnessExecAllowed() {
		return nil, pipeline.Request{}, http.StatusForbidden,
			errors.New("witness code execution is disabled by default; set ARTEX_ALLOW_WITNESS_EXEC=true inside a sandboxed deployment or set witness_all=false")
	}

	repoURL := strings.TrimSpace(req.RepoURL)
	repoDir := strings.TrimSpace(req.RepoDir)
	if repoURL != "" && repoDir != "" {
		return nil, pipeline.Request{}, http.StatusBadRequest, errors.New("provide either repo_url or repo_dir, not both")
	}
	if repoURL == "" && repoDir == "" {
		return nil, pipeline.Request{}, http.StatusBadRequest, errors.New("either repo_url or repo_dir is required")
	}

	source := repoURL
	sourceType := "git"
	if repoDir != "" {
		resolved := s.resolveAnalysisPath(repoDir)
		if resolved == "" {
			return nil, pipeline.Request{}, http.StatusBadRequest, errors.New("repo_dir is outside the configured workspace jail")
		}
		source = resolved
		sourceType = "local"
	}

	modelNames := req.Models
	if len(modelNames) == 0 {
		modelNames = []string{"deepseek-flash"}
	}
	specs := make([]orchestrator.ModelSpec, 0, len(modelNames))
	canonicalModels := make([]string, 0, len(modelNames))
	for _, mn := range modelNames {
		spec, err := orchestrator.ResolveModelSpec(mn)
		if err != nil {
			return nil, pipeline.Request{}, http.StatusBadRequest, err
		}
		specs = append(specs, spec)
		canonicalModels = append(canonicalModels, spec.Name)
	}

	mode := cache.ModeIncremental
	trials := 1
	if strings.EqualFold(strings.TrimSpace(req.Mode), string(cache.ModeBenchmark)) {
		mode = cache.ModeBenchmark
		trials = req.Trials
		if trials <= 0 {
			trials = 1
		}
		if trials > cache.MaxBenchmarkTrials {
			return nil, pipeline.Request{}, http.StatusBadRequest,
				fmt.Errorf("trials %d exceeds hard cap of %d", trials, cache.MaxBenchmarkTrials)
		}
	}

	var witnessSpec *orchestrator.ModelSpec
	if wm := strings.TrimSpace(req.WitnessModel); wm != "" {
		ws, err := orchestrator.ResolveModelSpec(wm)
		if err != nil {
			return nil, pipeline.Request{}, http.StatusBadRequest, err
		}
		ws.MaxTokens = 32768
		witnessSpec = &ws
	}

	runID := existingRunID
	if runID == "" {
		runID = "orch-" + uuid.New().String()[:12]
	}

	baseWorkDir := filepath.Join(os.TempDir(), "artex-veritas-orchestrate")
	if s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		baseWorkDir = filepath.Join(s.m.dir, "orchestrate")
	}
	runDir := filepath.Join(baseWorkDir, "runs", runID)
	cpDir := filepath.Join(runDir, "checkpoints")

	initProg, _ := json.Marshal(pipeline.ProgressSnapshot{
		Stage:   "queued",
		Percent: 0,
		Message: "Queued for execution",
	})

	rec := &db.OrchestrationRunRecord{
		RunID:         runID,
		ProjectName:   strings.TrimSpace(req.ProjectName),
		RepoSource:    source,
		SourceType:    sourceType,
		GitRef:        strings.TrimSpace(req.GitRef),
		Mode:          string(mode),
		TrialCount:    trials,
		WitnessAll:    witnessAll,
		Models:        canonicalModels,
		Status:        "queued",
		CheckpointDir: cpDir,
		ProgressJSON:  initProg,
		CreatedBy:     actor,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}

	if s.m != nil && s.m.pg != nil {
		if isResume {
			if err := s.m.pg.UpdateOrchestrationRun(rec); err != nil {
				return nil, pipeline.Request{}, http.StatusInternalServerError, err
			}
		} else {
			if _, err := s.m.pg.CreateOrchestrationRun(rec); err != nil {
				return nil, pipeline.Request{}, http.StatusInternalServerError, err
			}
		}
	}
	orchMemMu.Lock()
	copyRec := *rec
	orchMemRuns[runID] = &copyRec
	orchMemMu.Unlock()

	pipeReq := pipeline.Request{
		ProjectName:   rec.ProjectName,
		RepoSource:    source,
		GitRef:        rec.GitRef,
		WorkDir:       baseWorkDir,
		TokenEnvVar:   strings.TrimSpace(req.TokenEnvVar),
		Models:        specs,
		Mode:          mode,
		TrialCount:    trials,
		Concurrency:   req.Concurrency,
		WitnessAll:    witnessAll,
		WitnessModel:  witnessSpec,
		Resume:        isResume,
		OutputDir:     runDir,
		CheckpointDir: cpDir,
		CacheFilePath: filepath.Join(baseWorkDir, "audit_cache.json"),
	}
	return rec, pipeReq, http.StatusAccepted, nil
}

func (s *Server) launchOrchestrationAsync(rec *db.OrchestrationRunRecord, pipeReq pipeline.Request) {
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	go func() {
		runCtx, cancel := context.WithTimeout(baseCtx, 45*time.Minute)
		defer cancel()

		cur := *rec
		cur.Status = "running"
		s.saveOrchestrationRecord(&cur)

		pipeReq.OnProgress = func(p pipeline.ProgressSnapshot) {
			raw, _ := json.Marshal(p)
			cur.ProgressJSON = raw
			cur.TotalCostUSD = p.RunningCostUSD
			s.saveOrchestrationRecord(&cur)
		}

		res, err := pipeline.Run(runCtx, pipeReq)
		now := time.Now().UTC()
		if err != nil {
			cur.Status = "failed"
			cur.ErrorText = err.Error()
			failProg, _ := json.Marshal(pipeline.ProgressSnapshot{
				Stage:   "failed",
				Percent: 100,
				Message: err.Error(),
			})
			cur.ProgressJSON = failProg
			cur.CompletedAt = &now
			s.saveOrchestrationRecord(&cur)
			return
		}

		cur.Status = "completed"
		cur.ErrorText = ""
		cur.ProjectName = res.ProjectName
		if res.Snapshot != nil {
			cur.RepoDir = res.Snapshot.RepoDir
			cur.CommitSHA = res.Snapshot.CommitSHA
		}
		if res.Dedup != nil {
			cur.ConsensusJSON, _ = json.Marshal(res.Dedup.Matrix)
		}
		if res.Witness != nil {
			cur.WitnessSummaryJSON, _ = json.Marshal(res.Witness.Summary)
		}
		if res.Posture != nil {
			cur.PostureJSON, _ = json.Marshal(res.Posture)
		}
		if res.ExecutionProof != nil {
			cur.ProofSHA256 = res.ExecutionProof.ProofSHA256
		}
		cur.TotalCostUSD = res.TotalCostUSD
		cur.CompletedAt = &now
		s.saveOrchestrationRecord(&cur)
	}()
}

func (s *Server) saveOrchestrationRecord(rec *db.OrchestrationRunRecord) {
	rec.UpdatedAt = time.Now().UTC()
	orchMemMu.Lock()
	copyRec := *rec
	orchMemRuns[rec.RunID] = &copyRec
	orchMemMu.Unlock()
	if s.m != nil && s.m.pg != nil {
		_ = s.m.pg.UpdateOrchestrationRun(rec)
	}
}

func (s *Server) loadOrchestrationRecord(runID string) (*db.OrchestrationRunRecord, error) {
	if s.m != nil && s.m.pg != nil {
		return s.m.pg.GetOrchestrationRun(runID)
	}
	orchMemMu.RLock()
	rec, ok := orchMemRuns[runID]
	orchMemMu.RUnlock()
	if !ok {
		return nil, db.ErrAnalysisNotFound
	}
	copyRec := *rec
	return &copyRec, nil
}

// toolOrchestrateFullRepoAudit exposes the native end-to-end repository audit
// orchestrator as a deterministic host tool for specialist security agents.
func (s *Server) toolOrchestrateFullRepoAudit() actool.CoreTool {
	return wrTool("orchestrate_full_repo_audit",
		"Launch a native end-to-end repository security audit (hardened local or remote Git intake -> 100%-file auto-sharding with incremental cache -> multi-model fan-out -> deterministic consensus clustering -> automated 100%-finding defensive witness verification -> signed Execution Proof & OWASP ASVS posture).",
		objSchema(map[string]any{
			"project_name":  strParam("Optional display name for the project"),
			"repo_url":      strParam("Remote HTTPS or SSH Git repository URL (mutually exclusive with repo_dir)"),
			"repo_dir":      strParam("Local repository path inside the workspace jail (mutually exclusive with repo_url)"),
			"git_ref":       strParam("Optional Git branch, tag, or commit SHA"),
			"models":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Model presets (e.g. ['deepseek-flash','gemini-helium'])"},
			"mode":          strParam("Execution mode: 'incremental' (default) or 'benchmark'"),
			"trials":        map[string]any{"type": "integer", "description": "Benchmark trial count (1..3 when mode='benchmark')"},
			"witness_all":   map[string]any{"type": "boolean", "description": "Run defensive witness verification across 100% of deduplicated findings (requires ARTEX_ALLOW_WITNESS_EXEC=true)"},
			"witness_model": strParam("Optional model preset for witness test synthesis (default: deepseek-flash)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req orchestrateStartRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			rec, pipeReq, _, err := s.prepareOrchestrationRun(req, "agent:orchestrator", false, "")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.launchOrchestrationAsync(rec, pipeReq)
			return jsonResult(rec)
		})
}
