"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  ClipboardCheckIcon,
  Code2Icon,
  DownloadIcon,
  FileCode2Icon,
  FileSearch2Icon,
  GitBranchIcon,
  GitPullRequestIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  UploadIcon,
  XCircleIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  AuditCacheStats,
  BenchmarkAggregate,
  BinArtifact,
  CompliancePostureReport,
  DeltaPlan,
  ExecutionProofRecord,
  IntelChunk,
  IntelCitationAudit,
  IntelDocument,
  IntelTimeline,
  IntelTimelineEvent,
  OrchestrationRunRecord,
  PatchCandidate,
  PatchRun,
  SASTAnalyzerInfo,
  SASTCodeSlice,
  SASTIssue,
  SASTScan,
  SBOMRecord,
  SecuritySource,
  WitnessRunRecord,
  WitnessSummary,
} from "@/lib/types";

const ORCHESTRATION_MODEL_OPTIONS = [
  { id: "gemini-helium", label: "Gemini Helium (High)" },
  { id: "gemini-4-neon", label: "Gemini 4 Neon (Medium)" },
  { id: "deepseek-flash", label: "DeepSeek-V4.1-Flash (High)" },
  { id: "deepseek-v4-pro", label: "DeepSeek-V4-Pro (High)" },
  { id: "anthropic/claude-sonnet-5.6", label: "Claude Sonnet 5.6 (OpenRouter)" },
  { id: "anthropic/claude-opus-5.6", label: "Claude Opus 5.6 (OpenRouter)" },
  { id: "openai/gpt-6.2-sol", label: "GPT-6.2 Sol (OpenRouter)" },
];

const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-500/15 text-red-600 dark:text-red-400",
  high: "bg-orange-500/15 text-orange-600 dark:text-orange-400",
  medium: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  low: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
  info: "bg-slate-500/15 text-slate-600 dark:text-slate-400",
};

const GRADE_STYLE: Record<string, string> = {
  A: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  B: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
  C: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  D: "bg-orange-500/15 text-orange-600 dark:text-orange-400",
  F: "bg-red-500/15 text-red-600 dark:text-red-400",
};

const GATE_STYLE: Record<string, string> = {
  pass: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  warn: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  warning: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  block: "bg-red-500/15 text-red-600 dark:text-red-400",
  fail: "bg-red-500/15 text-red-600 dark:text-red-400",
};

function Pill({ text, cls }: { text: string; cls?: string }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 font-medium text-[11px] ${cls ?? "bg-muted text-muted-foreground"}`}>
      {text}
    </span>
  );
}

function UnifiedDiffViewer({ diff }: { diff: string }) {
  const lines = diff.replace(/\r\n/g, "\n").split("\n");
  return (
    <div className="max-h-72 overflow-auto rounded-md border bg-zinc-950 p-2 font-mono text-xs text-zinc-200">
      {lines.map((line, i) => {
        let cls = "text-zinc-300";
        if (line.startsWith("+") && !line.startsWith("+++")) cls = "bg-emerald-950/70 text-emerald-300";
        else if (line.startsWith("-") && !line.startsWith("---")) cls = "bg-red-950/70 text-red-300";
        else if (line.startsWith("@@")) cls = "bg-sky-950/70 text-sky-300";
        else if (line.startsWith("---") || line.startsWith("+++")) cls = "font-semibold text-amber-300";
        return (
          <div key={i} className={`whitespace-pre px-1.5 py-0.5 ${cls}`}>
            {line || " "}
          </div>
        );
      })}
    </div>
  );
}

export default function AppSecAnalysisPage() {
  const t = useTranslations("analysisPage");
  const [tab, setTab] = React.useState("sast");
  const [loading, setLoading] = React.useState(false);

  // SAST state
  const [analyzers, setAnalyzers] = React.useState<SASTAnalyzerInfo[]>([]);
  const [scans, setScans] = React.useState<SASTScan[]>([]);
  const [issues, setIssues] = React.useState<SASTIssue[]>([]);
  const [scanTarget, setScanTarget] = React.useState("");
  const [sarifText, setSarifText] = React.useState("");
  const [sarifTool, setSarifTool] = React.useState("semgrep");
  const [sevFilter, setSevFilter] = React.useState("all");
  const [sliceOpen, setSliceOpen] = React.useState(false);
  const [sliceData, setSliceData] = React.useState<SASTCodeSlice | null>(null);
  const [sliceLoading, setSliceLoading] = React.useState(false);

  // Binary Forensics state
  const [artifacts, setArtifacts] = React.useState<BinArtifact[]>([]);
  const [selectedArtifact, setSelectedArtifact] = React.useState<BinArtifact | null>(null);
  const [binPath, setBinPath] = React.useState("");

  // Patch & Regression state
  const [patches, setPatches] = React.useState<PatchCandidate[]>([]);
  const [selectedPatch, setSelectedPatch] = React.useState<PatchCandidate | null>(null);
  const [patchRuns, setPatchRuns] = React.useState<PatchRun[]>([]);
  const [patchTitle, setPatchTitle] = React.useState("");
  const [patchRepo, setPatchRepo] = React.useState("");
  const [patchRationale, setPatchRationale] = React.useState("");
  const [patchDiff, setPatchDiff] = React.useState("");
  const [patchCmd, setPatchCmd] = React.useState("go test ./...");
  const [branchDialogOpen, setBranchDialogOpen] = React.useState(false);
  const [branchTargetPatch, setBranchTargetPatch] = React.useState<PatchCandidate | null>(null);
  const [branchNameInput, setBranchNameInput] = React.useState("");
  const [branchBaseRefInput, setBranchBaseRefInput] = React.useState("HEAD");
  const [branchModelInput, setBranchModelInput] = React.useState("");
  const [branchExporting, setBranchExporting] = React.useState(false);

  // Threat-Intel QA state
  const [docs, setDocs] = React.useState<IntelDocument[]>([]);
  const [timelines, setTimelines] = React.useState<IntelTimeline[]>([]);
  const [sources, setSources] = React.useState<SecuritySource[]>([]);
  const [docTitle, setDocTitle] = React.useState("");
  const [docFormat, setDocFormat] = React.useState("markdown");
  const [docSourceURI, setDocSourceURI] = React.useState("");
  const [docContent, setDocContent] = React.useState("");
  const [searchQuery, setSearchQuery] = React.useState("");
  const [searchResults, setSearchResults] = React.useState<IntelChunk[]>([]);
  const [iocSourceId, setIocSourceId] = React.useState("");
  const [citeText, setCiteText] = React.useState("");
  const [citeAudit, setCiteAudit] = React.useState<IntelCitationAudit | null>(null);
  const [tlTitle, setTlTitle] = React.useState("");
  const [tlEvents, setTlEvents] = React.useState<IntelTimelineEvent[]>([
    { timestamp: new Date().toISOString().slice(0, 10), summary: "", citations: [] },
  ]);

  // Compliance & SBOM state
  const [posture, setPosture] = React.useState<CompliancePostureReport | null>(null);
  const [sboms, setSboms] = React.useState<SBOMRecord[]>([]);
  const [sbomRepo, setSbomRepo] = React.useState("");
  const [sbomName, setSbomName] = React.useState("");
  const [sbomRaw, setSbomRaw] = React.useState("");
  const [proofs, setProofs] = React.useState<ExecutionProofRecord[]>([]);
  const [proofRepo, setProofRepo] = React.useState("");
  const [proofProject, setProofProject] = React.useState("");
  const [proofBusy, setProofBusy] = React.useState(false);

  // Incremental Cache & 1..3 Trial Benchmarks state
  const [cacheStats, setCacheStats] = React.useState<AuditCacheStats | null>(null);
  const [deltaRepo, setDeltaRepo] = React.useState("");
  const [deltaModel, setDeltaModel] = React.useState("deepseek-flash");
  const [deltaMode, setDeltaMode] = React.useState<"incremental" | "benchmark">("incremental");
  const [deltaTrial, setDeltaTrial] = React.useState("1");
  const [deltaPlan, setDeltaPlan] = React.useState<DeltaPlan | null>(null);
  const [deltaBusy, setDeltaBusy] = React.useState(false);
  const [benchAggs, setBenchAggs] = React.useState<BenchmarkAggregate[]>([]);

  // Safe Defensive Witness Verification state
  const [witnessRuns, setWitnessRuns] = React.useState<WitnessRunRecord[]>([]);
  const [witnessSummary, setWitnessSummary] = React.useState<WitnessSummary | null>(null);
  const [witnessRepo, setWitnessRepo] = React.useState("");
  const [witnessFindingRef, setWitnessFindingRef] = React.useState("");
  const [witnessTestFile, setWitnessTestFile] = React.useState("");
  const [witnessTestCode, setWitnessTestCode] = React.useState("");
  const [witnessDiff, setWitnessDiff] = React.useState("");
  const [witnessBusy, setWitnessBusy] = React.useState(false);

  // Full Repo Orchestrator state
  const [orchRuns, setOrchRuns] = React.useState<OrchestrationRunRecord[]>([]);
  const [selectedOrchRun, setSelectedOrchRun] = React.useState<OrchestrationRunRecord | null>(null);
  const [orchSource, setOrchSource] = React.useState("");
  const [orchGitRef, setOrchGitRef] = React.useState("");
  const [orchProject, setOrchProject] = React.useState("");
  const [orchModels, setOrchModels] = React.useState<string[]>(["deepseek-flash", "gemini-helium"]);
  const [orchMode, setOrchMode] = React.useState<"incremental" | "benchmark">("incremental");
  const [orchTrials, setOrchTrials] = React.useState("1");
  const [orchWitnessAll, setOrchWitnessAll] = React.useState(true);
  const [orchBusy, setOrchBusy] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [an, sc, is, bin, pt, dc, tl, src, pos, sb, prf, cSt, bAg, wRes, oRuns] = await Promise.all([
        api.analysisAnalyzers().catch(() => []),
        api.analysisSASTScans().catch(() => []),
        api.analysisSASTIssues({ limit: 100 }).catch(() => []),
        api.analysisBinArtifacts().catch(() => []),
        api.analysisPatches().catch(() => []),
        api.analysisIntelDocuments().catch(() => []),
        api.analysisIntelTimelines().catch(() => []),
        api.securitySources().catch(() => []),
        api.analysisCompliancePosture().catch(() => null),
        api.analysisSBOMs().catch(() => []),
        api.analysisExecutionProofs().catch(() => []),
        api.analysisCacheStats().catch(() => null),
        api.analysisBenchmarks().catch(() => null),
        api.analysisWitnessRuns().catch(() => null),
        api.analysisOrchestrationRuns(20).catch(() => []),
      ]);
      setAnalyzers(an);
      setScans(sc);
      setIssues(is);
      setArtifacts(bin);
      setSelectedArtifact((prev) => prev ?? (bin.length > 0 ? bin[0] : null));
      setPatches(pt);
      setDocs(dc);
      setTimelines(tl);
      setSources(src);
      setIocSourceId((prev) => prev || (src.length > 0 ? String(src[0].id) : ""));
      if (pos) setPosture(pos.report);
      setSboms(sb);
      setProofs(prf);
      if (cSt) setCacheStats(cSt.stats);
      if (bAg) setBenchAggs(bAg.aggregates ?? []);
      if (wRes) {
        setWitnessRuns(wRes.runs ?? []);
        setWitnessSummary(wRes.summary);
      }
      setOrchRuns(oRuns);
      setSelectedOrchRun((prev) => {
        if (prev) {
          const updated = oRuns.find((r) => r.run_id === prev.run_id);
          if (updated) return updated;
        }
        return oRuns.length > 0 ? oRuns[0] : null;
      });
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const scanRootById = React.useMemo(() => {
    const m = new Map<number, string>();
    for (const s of scans) m.set(s.id, s.target_dir);
    return m;
  }, [scans]);

  // ---- SAST handlers ----
  async function handleRunScan() {
    if (!scanTarget.trim()) {
      toast.error("Enter a target directory to scan");
      return;
    }
    try {
      const res = await api.analysisRunSASTScan({ target_dir: scanTarget.trim() });
      toast.success(`Scan #${res.scan.id} finished (${res.issues.length} issues)`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleImportSARIF() {
    if (!sarifText.trim()) {
      toast.error("Paste SARIF 2.1.0 JSON first");
      return;
    }
    try {
      const res = await api.analysisImportSARIF({ sarif: sarifText, tool_name: sarifTool, target_dir: scanTarget.trim() });
      toast.success(`Imported SARIF scan #${res.scan.id} (${res.issues.length} issues)`);
      setSarifText("");
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleSliceIssue(iss: SASTIssue) {
    const root = scanRootById.get(iss.scan_id) || scanTarget.trim();
    if (!root) {
      toast.error("Set the repository directory in Run Local Static Scan so the code slicer knows the repo root.");
      return;
    }
    setSliceOpen(true);
    setSliceLoading(true);
    setSliceData(null);
    try {
      const data = await api.analysisSliceCode({
        repo_root: root,
        file_path: iss.file_path,
        focus_line: iss.start_line || 1,
        before_lines: 18,
        after_lines: 18,
        include_callers: true,
      });
      setSliceData(data);
    } catch (e) {
      toast.error((e as Error).message);
      setSliceOpen(false);
    } finally {
      setSliceLoading(false);
    }
  }

  async function handleTriage(id: number, status: SASTIssue["triage_status"]) {
    try {
      await api.analysisTriageSASTIssue(id, { triage_status: status, triage_note: `Updated via workbench to ${status}` });
      toast.success(`Issue #${id} marked ${status}`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handlePromote(id: number) {
    try {
      const r = await api.analysisPromoteSASTIssue(id);
      toast.success(`Promoted SAST issue #${id} to Finding #${r.finding_id}`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  // ---- Binary Forensics handlers ----
  async function handleInspectPath() {
    if (!binPath.trim()) {
      toast.error("Enter a binary path inside the workspace");
      return;
    }
    try {
      const art = await api.analysisInspectBinary({ file_path: binPath.trim() });
      toast.success(`Inspected ${art.file_name} (Grade ${art.hardening_grade})`);
      setSelectedArtifact(art);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleUploadBinary(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 16 * 1024 * 1024) {
      toast.error("Browser upload capped at 16 MiB (use server file path for larger binaries)");
      return;
    }
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let binStr = "";
    for (let i = 0; i < bytes.length; i++) binStr += String.fromCharCode(bytes[i]);
    const b64 = btoa(binStr);
    try {
      const art = await api.analysisInspectBinary({ file_name: file.name, content_base64: b64 });
      toast.success(`Inspected ${art.file_name} (Grade ${art.hardening_grade})`);
      setSelectedArtifact(art);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      e.target.value = "";
    }
  }

  // ---- Patch handlers ----
  async function handleSelectPatch(p: PatchCandidate) {
    setSelectedPatch(p);
    try {
      const runs = await api.analysisPatchRuns(p.id);
      setPatchRuns(runs);
    } catch {
      setPatchRuns([]);
    }
  }

  async function handleCreatePatch() {
    if (!patchTitle.trim() || !patchRepo.trim() || !patchDiff.trim()) {
      toast.error("Title, repo directory, and unified diff are required");
      return;
    }
    const cmd = patchCmd.trim() ? patchCmd.trim().split(/\s+/) : [];
    try {
      const cand = await api.analysisCreatePatch({
        title: patchTitle.trim(),
        rationale: patchRationale.trim(),
        repo_dir: patchRepo.trim(),
        unified_diff: patchDiff,
        test_command: cmd,
      });
      toast.success(`Patch candidate #${cand.id} created`);
      setSelectedPatch(cand);
      setPatchRuns([]);
      setPatchTitle("");
      setPatchDiff("");
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleVerifyPatch(id: number) {
    try {
      const res = await api.analysisVerifyPatch(id);
      toast.success(
        res.run.tests_passed
          ? `Patch #${id} verified (regression-free in ${res.run.duration_ms}ms)`
          : `Patch #${id} verification failed: ${res.run.error || "test failure"}`,
      );
      setSelectedPatch(res.candidate);
      const runs = await api.analysisPatchRuns(id);
      setPatchRuns(runs);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleDecidePatch(id: number, approve: boolean) {
    try {
      const updated = await api.analysisDecidePatch(id, approve);
      toast.success(`Patch #${id} ${approve ? "approved" : "rejected"}`);
      setSelectedPatch(updated);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  function handleOpenBranchDialog(p: PatchCandidate) {
    setBranchTargetPatch(p);
    setBranchNameInput(p.applied_branch ? "" : `artex/patch/patch-${p.id}`);
    setBranchBaseRefInput(p.applied_base_ref || "HEAD");
    setBranchModelInput("");
    setBranchDialogOpen(true);
  }

  async function handleExportPatchBranch() {
    if (!branchTargetPatch) return;
    setBranchExporting(true);
    try {
      const res = await api.analysisApplyPatchBranch(branchTargetPatch.id, {
        branch_name: branchNameInput.trim() || undefined,
        base_ref: branchBaseRefInput.trim() || undefined,
        model_label: branchModelInput.trim() || undefined,
      });
      toast.success(
        `Exported patch #${branchTargetPatch.id} to branch ${res.export.branch_name} (${res.export.commit_sha.slice(0, 8)})`,
      );
      setSelectedPatch(res.candidate);
      setBranchDialogOpen(false);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBranchExporting(false);
    }
  }

  // ---- Threat-Intel QA handlers ----
  async function handleIngestDoc() {
    if (!docTitle.trim() || !docContent.trim()) {
      toast.error("Document title and content are required");
      return;
    }
    try {
      const doc = await api.analysisIngestIntelDocument({
        title: docTitle.trim(),
        format: docFormat,
        source_uri: docSourceURI.trim(),
        content: docContent,
      });
      toast.success(`Indexed "${doc.title}" (${doc.chunk_count} chunks, ${doc.indicators.length} indicators)`);
      setDocTitle("");
      setDocContent("");
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleSearchIntel() {
    if (!searchQuery.trim()) return;
    try {
      const chunks = await api.analysisSearchIntelChunks(searchQuery.trim());
      setSearchResults(chunks);
      if (chunks.length === 0) toast.info("No matching advisory chunks found");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleVerifyCitations() {
    if (!citeText.trim()) return;
    try {
      const res = await api.analysisVerifyCitations(citeText);
      setCiteAudit(res);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleSaveTimeline() {
    const validEvents = tlEvents.filter((ev) => ev.timestamp.trim() && ev.summary.trim());
    if (!tlTitle.trim() || validEvents.length === 0) {
      toast.error("Timeline title and at least one event (timestamp + summary) are required");
      return;
    }
    try {
      await api.analysisCreateIntelTimeline({ title: tlTitle.trim(), events: validEvents });
      toast.success("Timeline saved");
      setTlTitle("");
      setTlEvents([{ timestamp: new Date().toISOString().slice(0, 10), summary: "", citations: [] }]);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleExtractIOCs(docId: number) {
    const sid = Number(iocSourceId);
    if (!sid) {
      toast.error("Select a registered Threat Intel source first");
      return;
    }
    try {
      const res = await api.analysisExtractIntelIOCs(docId, sid);
      toast.success(`Imported ${res.imported} IOCs into Threat Intel Hub (${res.skipped} skipped)`);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  // ---- Compliance & SBOM handlers ----
  async function handleGenerateSBOM() {
    if (!sbomRepo.trim()) {
      toast.error("Enter a repository directory for CycloneDX SBOM generation");
      return;
    }
    try {
      const rec = await api.analysisGenerateSBOM({ repo_dir: sbomRepo.trim(), project_name: sbomName.trim() });
      toast.success(`Generated CycloneDX 1.5 SBOM (${rec.component_count} components)`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleImportSBOM() {
    if (!sbomRaw.trim()) {
      toast.error("Paste CycloneDX JSON first");
      return;
    }
    try {
      const rec = await api.analysisImportSBOM(sbomRaw);
      toast.success(`Imported CycloneDX SBOM (${rec.component_count} components)`);
      setSbomRaw("");
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleGenerateProof() {
    setProofBusy(true);
    try {
      const res = await api.analysisGenerateExecutionProof({
        project_name: proofProject.trim() || undefined,
        repo_dir: proofRepo.trim() || undefined,
      });
      toast.success(
        `Execution Proof #${res.record.id} generated (${res.record.executed_count}/${res.record.applicable_count} capabilities executed, digest ${res.digest_verified ? "verified" : "mismatch"})`,
      );
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setProofBusy(false);
    }
  }

  async function handlePlanDelta() {
    if (!deltaRepo.trim() || !deltaModel.trim()) {
      toast.error("Enter a repository path and model identifier");
      return;
    }
    setDeltaBusy(true);
    try {
      const plan = await api.analysisCachePlanDelta({
        repo_dir: deltaRepo.trim(),
        mode: deltaMode,
        trial_index: deltaMode === "benchmark" ? Number(deltaTrial) || 1 : 0,
        model: deltaModel.trim(),
      });
      setDeltaPlan(plan);
      toast.success(
        `Delta plan ready (${plan.namespace}): ${plan.hit_count}/${plan.total_files} cache hits (${plan.miss_count} files need LLM calls)`,
      );
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setDeltaBusy(false);
    }
  }

  async function handleRunWitness() {
    if (!witnessRepo.trim() || !witnessTestFile.trim() || !witnessTestCode.trim()) {
      toast.error("Enter repo directory, witness test filename, and test code");
      return;
    }
    setWitnessBusy(true);
    try {
      const rec = await api.analysisRunWitness({
        repo_dir: witnessRepo.trim(),
        finding_ref: witnessFindingRef.trim() || undefined,
        test_file_path: witnessTestFile.trim(),
        test_code: witnessTestCode,
        unified_diff: witnessDiff.trim() || undefined,
      });
      toast.success(`Witness #${rec.id}: ${rec.result.verdict} (${rec.result.duration_ms}ms)`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setWitnessBusy(false);
    }
  }

  function toggleOrchModel(modelId: string) {
    setOrchModels((prev) => (prev.includes(modelId) ? prev.filter((m) => m !== modelId) : [...prev, modelId]));
  }

  async function handleStartOrchestration() {
    const src = orchSource.trim();
    if (!src) {
      toast.error("Enter a Git repository URL (https:// or ssh://) or local workspace path");
      return;
    }
    if (orchModels.length === 0) {
      toast.error("Select at least one auditing model");
      return;
    }
    setOrchBusy(true);
    try {
      const isRemote = /^(https?|ssh|git):\/\//i.test(src);
      const rec = await api.analysisStartOrchestration({
        project_name: orchProject.trim() || undefined,
        repo_url: isRemote ? src : undefined,
        repo_dir: isRemote ? undefined : src,
        git_ref: orchGitRef.trim() || undefined,
        models: orchModels,
        mode: orchMode,
        trials: orchMode === "benchmark" ? Number(orchTrials) || 1 : 1,
        witness_all: orchWitnessAll,
      });
      setSelectedOrchRun(rec);
      toast.success(`Started end-to-end audit ${rec.run_id} (${rec.models.length} model(s), ${rec.mode} mode)`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setOrchBusy(false);
    }
  }

  async function handleResumeOrchestration(runId: string) {
    setOrchBusy(true);
    try {
      const rec = await api.analysisResumeOrchestration(runId);
      setSelectedOrchRun(rec);
      toast.success(`Resumed audit ${rec.run_id} from saved shard/witness checkpoints`);
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setOrchBusy(false);
    }
  }

  const latestProof = proofs[0] ?? null;
  const filteredIssues = sevFilter === "all" ? issues : issues.filter((i) => i.severity === sevFilter);

  return (
    <div className="flex flex-col gap-5 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-2xl tracking-tight">
            <ShieldCheckIcon className="size-6 text-primary" />
            {t("title")}
          </h1>
          <p className="text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCwIcon className={`size-4 ${loading ? "animate-spin" : ""}`} /> {t("refresh")}
        </Button>
      </div>

      <Tabs value={tab} onValueChange={setTab} className="w-full">
        <TabsList className="grid w-full grid-cols-6">
          <TabsTrigger value="orchestrate" className="gap-1.5">
            <PlayIcon className="size-4" /> Full Repo Audit ({orchRuns.length})
          </TabsTrigger>
          <TabsTrigger value="sast" className="gap-1.5">
            <FileCode2Icon className="size-4" /> {t("tabs.sast")} ({issues.length})
          </TabsTrigger>
          <TabsTrigger value="binary" className="gap-1.5">
            <FileSearch2Icon className="size-4" /> {t("tabs.binary")} ({artifacts.length})
          </TabsTrigger>
          <TabsTrigger value="patches" className="gap-1.5">
            <GitPullRequestIcon className="size-4" /> {t("tabs.patches")} ({patches.length})
          </TabsTrigger>
          <TabsTrigger value="intel" className="gap-1.5">
            <SearchIcon className="size-4" /> {t("tabs.intel")} ({docs.length})
          </TabsTrigger>
          <TabsTrigger value="compliance" className="gap-1.5">
            <ClipboardCheckIcon className="size-4" /> {t("tabs.compliance")}
          </TabsTrigger>
        </TabsList>

        {/* 0. Connect Repository & Run Full Audit (Native End-to-End Orchestrator) */}
        <TabsContent value="orchestrate" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheckIcon className="size-4 text-primary" />
                Connect Repository &amp; Run Full Audit
              </CardTitle>
              <CardDescription>
                Connect any local workspace directory or remote HTTPS/SSH Git repository to audit 100% of non-test
                source files with incremental caching, deterministic cross-model clustering, automated 100%-finding
                defensive witness verification, and a tamper-evident Execution Proof.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-3 md:grid-cols-3">
                <div className="space-y-1.5 md:col-span-2">
                  <Label htmlFor="orch-source">Git Repository URL or Local Workspace Path</Label>
                  <Input
                    id="orch-source"
                    placeholder="https://github.com/owner/repo or relative workspace path"
                    value={orchSource}
                    onChange={(e) => setOrchSource(e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="orch-ref">Branch / Tag / Commit SHA (optional)</Label>
                  <Input
                    id="orch-ref"
                    placeholder="main"
                    value={orchGitRef}
                    onChange={(e) => setOrchGitRef(e.target.value)}
                  />
                </div>
              </div>

              <div className="grid gap-3 md:grid-cols-3">
                <div className="space-y-1.5">
                  <Label htmlFor="orch-project">Project Label (optional)</Label>
                  <Input
                    id="orch-project"
                    placeholder="Auto-detected from repo"
                    value={orchProject}
                    onChange={(e) => setOrchProject(e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>Audit Cache Mode</Label>
                  <Select value={orchMode} onValueChange={(v) => setOrchMode(v as "incremental" | "benchmark")}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="incremental">Incremental Cache (0 calls on unchanged files)</SelectItem>
                      <SelectItem value="benchmark">Multi-Trial Benchmark (isolated 1-3 trials)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label>Benchmark Trials (max 3)</Label>
                  <Select value={orchTrials} onValueChange={setOrchTrials} disabled={orchMode !== "benchmark"}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="1">1 Trial</SelectItem>
                      <SelectItem value="2">2 Trials</SelectItem>
                      <SelectItem value="3">3 Trials (Mean +/- StdDev)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="space-y-2">
                <Label>Select Auditing Models ({orchModels.length} selected)</Label>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  {ORCHESTRATION_MODEL_OPTIONS.map((opt) => {
                    const checked = orchModels.includes(opt.id);
                    return (
                      <label
                        key={opt.id}
                        className={`flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-xs transition ${
                          checked ? "border-primary bg-primary/5 font-medium" : "border-border hover:bg-muted/50"
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleOrchModel(opt.id)}
                          className="accent-primary"
                        />
                        <span>{opt.label}</span>
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
                <label className="flex cursor-pointer items-center gap-2 text-xs">
                  <input
                    type="checkbox"
                    checked={orchWitnessAll}
                    onChange={(e) => setOrchWitnessAll(e.target.checked)}
                    className="accent-primary"
                  />
                  <span className="font-medium">Witness 100% of Findings</span>
                  <span className="text-muted-foreground">
                    (Runs isolated defensive Red-&gt;Green verification across every unique cluster)
                  </span>
                </label>
                <Button onClick={() => void handleStartOrchestration()} disabled={orchBusy}>
                  <PlayIcon className="size-4" />
                  {orchBusy ? "Launching..." : "Run Full Repository Audit"}
                </Button>
              </div>
            </CardContent>
          </Card>

          {selectedOrchRun && (
            <div className="grid gap-4 lg:grid-cols-2">
              <Card>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between gap-2">
                    <CardTitle className="font-mono text-sm">{selectedOrchRun.run_id}</CardTitle>
                    <div className="flex items-center gap-2">
                      <Pill
                        text={selectedOrchRun.status.toUpperCase()}
                        cls={
                          selectedOrchRun.status === "completed"
                            ? GRADE_STYLE.A
                            : selectedOrchRun.status === "failed"
                              ? GRADE_STYLE.F
                              : GRADE_STYLE.B
                        }
                      />
                      {selectedOrchRun.status === "failed" && (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => void handleResumeOrchestration(selectedOrchRun.run_id)}
                          disabled={orchBusy}
                        >
                          Resume from Checkpoint
                        </Button>
                      )}
                    </div>
                  </div>
                  <CardDescription className="truncate font-mono text-xs">
                    {selectedOrchRun.repo_source} ({selectedOrchRun.mode}, {selectedOrchRun.models.length} model(s))
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3 text-xs">
                  <div className="space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-medium capitalize">
                        Stage: {selectedOrchRun.progress_json?.stage ?? selectedOrchRun.status}
                      </span>
                      <span className="font-mono">{selectedOrchRun.progress_json?.percent ?? 0}%</span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                      <div
                        className="h-full bg-primary transition-all"
                        style={{ width: `${Math.min(100, Math.max(0, selectedOrchRun.progress_json?.percent ?? 0))}%` }}
                      />
                    </div>
                    {selectedOrchRun.progress_json?.message && (
                      <p className="text-muted-foreground">{selectedOrchRun.progress_json.message}</p>
                    )}
                    {selectedOrchRun.error_text && (
                      <p className="text-red-500">{selectedOrchRun.error_text}</p>
                    )}
                  </div>
                  <div className="grid grid-cols-3 gap-2 rounded-md border p-2.5">
                    <div>
                      <div className="text-muted-foreground">Total Cost</div>
                      <div className="font-mono font-semibold">${selectedOrchRun.total_cost_usd.toFixed(4)}</div>
                    </div>
                    <div>
                      <div className="text-muted-foreground">Unique Clusters</div>
                      <div className="font-mono font-semibold">
                        {selectedOrchRun.consensus_json?.total_unique ?? 0}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground">Proof SHA-256</div>
                      <div className="truncate font-mono">
                        {selectedOrchRun.proof_sha256 ? `${selectedOrchRun.proof_sha256.slice(0, 12)}...` : "Pending"}
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">100% Witness Verification Breakdown</CardTitle>
                  <CardDescription className="text-xs">
                    Deterministic verdicts across every deduplicated finding (zero silently skipped clusters)
                  </CardDescription>
                </CardHeader>
                <CardContent className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                  <div className="rounded border p-2">
                    <div className="text-muted-foreground">Confirmed (TP)</div>
                    <div className="font-mono font-semibold text-base text-red-500">
                      {selectedOrchRun.witness_summary_json?.confirmed_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded border p-2">
                    <div className="text-muted-foreground">Dismissed (FP)</div>
                    <div className="font-mono font-semibold text-base text-emerald-500">
                      {selectedOrchRun.witness_summary_json?.dismissed_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded border p-2">
                    <div className="text-muted-foreground">Verified Fixed</div>
                    <div className="font-mono font-semibold text-base text-sky-500">
                      {selectedOrchRun.witness_summary_json?.verified_fixed_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded border p-2">
                    <div className="text-muted-foreground">Needs Env</div>
                    <div className="font-mono font-semibold text-base text-amber-500">
                      {selectedOrchRun.witness_summary_json?.unverifiable_needs_env_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded border p-2">
                    <div className="text-muted-foreground">Needs Review</div>
                    <div className="font-mono font-semibold text-base">
                      {selectedOrchRun.witness_summary_json?.needs_review_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded border p-2">
                    <div className="text-muted-foreground">Decided TP %</div>
                    <div className="font-mono font-semibold text-base">
                      {(selectedOrchRun.witness_summary_json?.true_positive_rate_pct ?? 0).toFixed(1)}%
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {selectedOrchRun?.consensus_json?.full_repo_metrics &&
            selectedOrchRun.consensus_json.full_repo_metrics.length > 0 && (
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">Cross-Model Consensus Matrix</CardTitle>
                  <CardDescription className="text-xs">
                    Full-repo recall alongside apples-to-apples non-filtered shard overlap recall and cost per cluster
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Model</TableHead>
                        <TableHead>Caught</TableHead>
                        <TableHead>Full Recall</TableHead>
                        <TableHead>Overlap Recall</TableHead>
                        <TableHead>Exclusive</TableHead>
                        <TableHead>Cost (USD)</TableHead>
                        <TableHead>Cost / Cluster</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {selectedOrchRun.consensus_json.full_repo_metrics.map((m) => {
                        const overlap = selectedOrchRun.consensus_json?.overlap_shard_metrics?.find(
                          (o) => o.model === m.model,
                        );
                        return (
                          <TableRow key={m.model}>
                            <TableCell className="font-mono text-xs">{m.model}</TableCell>
                            <TableCell className="font-mono text-xs">{m.unique_caught}</TableCell>
                            <TableCell className="font-mono text-xs">{m.recall_pct.toFixed(1)}%</TableCell>
                            <TableCell className="font-mono text-xs">
                              {(overlap?.recall_pct ?? m.recall_pct).toFixed(1)}%
                            </TableCell>
                            <TableCell className="font-mono text-xs">{m.exclusive_count}</TableCell>
                            <TableCell className="font-mono text-xs">${m.total_cost_usd.toFixed(4)}</TableCell>
                            <TableCell className="font-mono text-xs">
                              ${m.cost_per_unique_cluster_usd.toFixed(5)}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            )}

          {orchRuns.length > 0 && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Recent Full-Repository Orchestration Runs</CardTitle>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Run ID</TableHead>
                      <TableHead>Repository</TableHead>
                      <TableHead>Mode</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Cost</TableHead>
                      <TableHead>Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {orchRuns.map((run) => (
                      <TableRow key={run.run_id}>
                        <TableCell className="font-mono text-xs">{run.run_id}</TableCell>
                        <TableCell className="max-w-[260px] truncate font-mono text-xs">{run.repo_source}</TableCell>
                        <TableCell className="text-xs">
                          {run.mode} ({run.trial_count}x)
                        </TableCell>
                        <TableCell>
                          <Pill
                            text={run.status.toUpperCase()}
                            cls={run.status === "completed" ? GRADE_STYLE.A : run.status === "failed" ? GRADE_STYLE.F : GRADE_STYLE.B}
                          />
                        </TableCell>
                        <TableCell className="font-mono text-xs">${run.total_cost_usd.toFixed(4)}</TableCell>
                        <TableCell className="space-x-2">
                          <Button size="sm" variant="outline" onClick={() => setSelectedOrchRun(run)}>
                            Inspect
                          </Button>
                          {run.status === "failed" && (
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => void handleResumeOrchestration(run.run_id)}
                            >
                              Resume
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* 1. SAST & CWE */}
        <TabsContent value="sast" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">{t("sast.analyzersTitle")}</CardTitle>
              <CardDescription>{t("sast.analyzersDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {analyzers.map((a) => (
                <Badge key={a.id} variant={a.installed ? "default" : "outline"} title={a.description}>
                  {a.name} {a.installed ? `(${a.version || "ready"})` : "(not installed)"}
                </Badge>
              ))}
            </CardContent>
          </Card>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">{t("sast.scanTitle")}</CardTitle>
                <CardDescription>{t("sast.scanDesc")}</CardDescription>
              </CardHeader>
              <CardContent className="flex gap-2">
                <Input
                  placeholder="/app/targets/my-repo or relative workspace path"
                  value={scanTarget}
                  onChange={(e) => setScanTarget(e.target.value)}
                />
                <Button onClick={() => void handleRunScan()}>
                  <PlayIcon className="size-4" /> Scan
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">{t("sast.sarifTitle")}</CardTitle>
                <CardDescription>{t("sast.sarifDesc")}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                <div className="flex gap-2">
                  <Input className="w-40" value={sarifTool} onChange={(e) => setSarifTool(e.target.value)} placeholder="tool name" />
                  <Button variant="secondary" onClick={() => void handleImportSARIF()}>
                    <UploadIcon className="size-4" /> Import SARIF
                  </Button>
                </div>
                <Textarea
                  rows={3}
                  className="font-mono text-xs"
                  placeholder='{"version":"2.1.0","runs":[...]}'
                  value={sarifText}
                  onChange={(e) => setSarifText(e.target.value)}
                />
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-3">
              <div>
                <CardTitle className="text-base">
                  {t("sast.issuesTitle")} ({filteredIssues.length})
                </CardTitle>
                <CardDescription>{scans.length} scans recorded</CardDescription>
              </div>
              <Select value={sevFilter} onValueChange={setSevFilter}>
                <SelectTrigger className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All severities</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Severity</TableHead>
                    <TableHead>CWE / Rule</TableHead>
                    <TableHead>Location</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredIssues.map((iss) => (
                    <TableRow key={iss.id}>
                      <TableCell>
                        <Pill text={iss.severity} cls={SEV_STYLE[iss.severity]} />
                        {iss.tainted && (
                          <span className="ml-1 inline-flex items-center text-red-500" title={iss.taint_reason}>
                            <ShieldAlertIcon className="size-3.5" />
                          </span>
                        )}
                      </TableCell>
                      <TableCell className="max-w-xs">
                        <div className="font-mono text-xs">{iss.cwe || iss.rule_id}</div>
                        <div className="truncate text-muted-foreground text-xs">{iss.message}</div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {iss.file_path}:{iss.start_line}
                      </TableCell>
                      <TableCell>
                        <Pill text={iss.triage_status} />
                      </TableCell>
                      <TableCell className="space-x-1 text-right">
                        <Button size="sm" variant="ghost" onClick={() => void handleSliceIssue(iss)}>
                          <Code2Icon className="size-3.5" /> {t("sast.sliceBtn")}
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleTriage(iss.id, "false_positive")}>
                          FP
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleTriage(iss.id, "confirmed")}>
                          Confirm
                        </Button>
                        {!iss.finding_id && (
                          <Button size="sm" onClick={() => void handlePromote(iss.id)}>
                            Promote
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                  {filteredIssues.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        No SAST issues yet. Run a scan or import a SARIF 2.1.0 report above.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 2. Binary Forensics */}
        <TabsContent value="binary" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">{t("binary.title")}</CardTitle>
              <CardDescription>{t("binary.desc")}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              <Input
                className="min-w-64 flex-1"
                placeholder="Path to binary inside workspace"
                value={binPath}
                onChange={(e) => setBinPath(e.target.value)}
              />
              <Button onClick={() => void handleInspectPath()}>Inspect Path</Button>
              <Label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-3 py-2 text-sm hover:bg-accent">
                <UploadIcon className="size-4" /> Upload Binary
                <input type="file" className="hidden" onChange={(e) => void handleUploadBinary(e)} />
              </Label>
            </CardContent>
          </Card>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-1">
              <CardHeader className="pb-2">
                <CardTitle className="text-base">Inspected Artifacts</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {artifacts.map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => setSelectedArtifact(a)}
                    className={`flex w-full items-center justify-between rounded-md border p-2.5 text-left text-sm transition ${
                      selectedArtifact?.id === a.id ? "border-primary bg-accent/50" : "hover:bg-accent/30"
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium">{a.file_name}</div>
                      <div className="font-mono text-muted-foreground text-xs">
                        {a.format} · {a.architecture} · {a.sha256.slice(0, 12)}…
                      </div>
                    </div>
                    <Pill text={`${a.hardening_grade} (${a.hardening_score})`} cls={GRADE_STYLE[a.hardening_grade]} />
                  </button>
                ))}
                {artifacts.length === 0 && (
                  <p className="py-6 text-center text-muted-foreground text-sm">No binary artifacts inspected yet.</p>
                )}
              </CardContent>
            </Card>

            <Card className="lg:col-span-2">
              <CardHeader className="pb-2">
                <CardTitle className="text-base">
                  {selectedArtifact ? `${selectedArtifact.file_name} — Hardening & Entropy Report` : "Select an artifact"}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {selectedArtifact ? (
                  <>
                    <div className="grid grid-cols-2 gap-2 rounded-md border p-3 font-mono text-xs sm:grid-cols-4">
                      <div>Format: {selectedArtifact.format}</div>
                      <div>Arch: {selectedArtifact.architecture} ({selectedArtifact.bits}-bit)</div>
                      <div>Entropy: {selectedArtifact.overall_entropy}</div>
                      <div>Packed: {selectedArtifact.packed_suspected ? "Suspected" : "No"}</div>
                    </div>
                    <div className="space-y-2">
                      <div className="font-medium text-sm">Compiler Hardening Controls</div>
                      {(selectedArtifact.report?.hardening?.controls ?? []).map((c) => (
                        <div key={c.control} className="flex items-start justify-between gap-3 rounded-md border p-2.5 text-xs">
                          <div>
                            <div className="font-medium">{c.control}</div>
                            <div className="text-muted-foreground">{c.detail}</div>
                            {c.remediation && <div className="mt-1 font-mono text-amber-600 dark:text-amber-400">Fix: {c.remediation}</div>}
                          </div>
                          <Pill
                            text={c.status}
                            cls={c.status === "pass" ? GRADE_STYLE.A : c.status === "partial" ? GRADE_STYLE.C : GRADE_STYLE.F}
                          />
                        </div>
                      ))}
                    </div>
                    {(selectedArtifact.report?.sections?.length ?? 0) > 0 && (
                      <div className="space-y-2">
                        <div className="font-medium text-sm">{t("binary.sectionsHeading")}</div>
                        <div className="max-h-56 overflow-auto rounded-md border">
                          <Table>
                            <TableHeader>
                              <TableRow>
                                <TableHead>Section</TableHead>
                                <TableHead>Perms</TableHead>
                                <TableHead>Size</TableHead>
                                <TableHead>Entropy</TableHead>
                              </TableRow>
                            </TableHeader>
                            <TableBody>
                              {selectedArtifact.report.sections.slice(0, 40).map((sec, idx) => (
                                <TableRow key={`${sec.name}-${idx}`}>
                                  <TableCell className="font-mono text-xs">{sec.name}</TableCell>
                                  <TableCell className="font-mono text-xs">{sec.permissions}</TableCell>
                                  <TableCell className="font-mono text-xs">{sec.size.toLocaleString()}</TableCell>
                                  <TableCell>
                                    <Pill text={String(sec.entropy)} cls={sec.high_entropy ? GRADE_STYLE.F : GRADE_STYLE.A} />
                                  </TableCell>
                                </TableRow>
                              ))}
                            </TableBody>
                          </Table>
                        </div>
                      </div>
                    )}
                  </>
                ) : (
                  <p className="py-10 text-center text-muted-foreground text-sm">Upload or inspect a binary to view hardening posture and section entropy.</p>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 3. Patch & Regression */}
        <TabsContent value="patches" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">{t("patches.proposeTitle")}</CardTitle>
              <CardDescription>{t("patches.proposeDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="grid gap-2 sm:grid-cols-3">
                <Input placeholder="Patch title" value={patchTitle} onChange={(e) => setPatchTitle(e.target.value)} />
                <Input placeholder="Target repo directory" value={patchRepo} onChange={(e) => setPatchRepo(e.target.value)} />
                <Input placeholder="Test command (e.g. go test ./...)" value={patchCmd} onChange={(e) => setPatchCmd(e.target.value)} />
              </div>
              <Input placeholder="Root-cause rationale" value={patchRationale} onChange={(e) => setPatchRationale(e.target.value)} />
              <Textarea
                rows={5}
                className="font-mono text-xs"
                placeholder={"--- a/file.go\n+++ b/file.go\n@@ -1,3 +1,3 @@\n..."}
                value={patchDiff}
                onChange={(e) => setPatchDiff(e.target.value)}
              />
              <Button onClick={() => void handleCreatePatch()}>Create Patch Candidate</Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-base">Patch Candidates &amp; Regression Status</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Title</TableHead>
                    <TableHead>Files</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Metrics</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {patches.map((p) => (
                    <TableRow key={p.id}>
                      <TableCell>
                        <div className="font-medium text-sm">{p.title}</div>
                        <div className="font-mono text-muted-foreground text-xs">{p.diff_hash.slice(0, 12)}</div>
                        {p.applied_branch && (
                          <div className="mt-1 inline-flex items-center gap-1 rounded bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                            <GitBranchIcon className="size-3" />
                            <span>{p.applied_branch}</span>
                            {p.applied_commit_sha ? <span>({p.applied_commit_sha.slice(0, 7)})</span> : null}
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{p.files.join(", ")}</TableCell>
                      <TableCell>
                        <Pill text={p.status} />
                      </TableCell>
                      <TableCell className="space-x-1">
                        {p.first_attempt_pass && <Pill text="pass@1" cls={GRADE_STYLE.A} />}
                        {p.regression_free && <Pill text="regression-free" cls={GRADE_STYLE.B} />}
                      </TableCell>
                      <TableCell className="space-x-1 text-right">
                        <Button size="sm" variant="ghost" onClick={() => void handleSelectPatch(p)}>
                          {t("patches.inspectBtn")}
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleVerifyPatch(p.id)}>
                          <PlayIcon className="size-3.5" /> Verify
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleDecidePatch(p.id, true)}>
                          <CheckCircle2Icon className="size-3.5 text-emerald-500" /> Approve
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleDecidePatch(p.id, false)}>
                          <XCircleIcon className="size-3.5 text-red-500" /> Reject
                        </Button>
                        {p.status === "approved" && (
                          <Button size="sm" variant="default" onClick={() => handleOpenBranchDialog(p)}>
                            <GitBranchIcon className="size-3.5" /> {t("patches.exportBranchBtn")}
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                  {patches.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        No patch candidates yet.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>

              {selectedPatch && (
                <div className="space-y-3 rounded-lg border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-medium text-sm">
                      {t("patches.diffTitle")} — #{selectedPatch.id} {selectedPatch.title}
                    </div>
                    <div className="font-mono text-muted-foreground text-xs">{selectedPatch.repo_dir}</div>
                  </div>
                  <UnifiedDiffViewer diff={selectedPatch.unified_diff} />
                  {patchRuns.length > 0 && (
                    <div className="space-y-2">
                      <div className="font-medium text-xs">Verification Runs ({patchRuns.length})</div>
                      {patchRuns.map((r) => (
                        <div key={r.id} className="rounded border p-2 text-xs">
                          <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono">
                              Attempt #{r.attempt_number} · {r.workspace_mode} · {r.duration_ms}ms
                            </span>
                            <Pill text={r.tests_passed ? "PASSED" : "FAILED"} cls={r.tests_passed ? GRADE_STYLE.A : GRADE_STYLE.F} />
                          </div>
                          <pre className="max-h-36 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                            {r.test_output || r.apply_output || r.error || "(no output)"}
                          </pre>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 4. Threat-Intel Multi-Hop QA */}
        <TabsContent value="intel" className="mt-4 space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">{t("intel.ingestTitle")}</CardTitle>
                <CardDescription>Chunks documents with overlap, builds PostgreSQL full-text indexes, screens prompt-injection taint, and extracts IOCs/CVEs/ATT&amp;CK IDs.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                <div className="grid gap-2 sm:grid-cols-3">
                  <Input className="sm:col-span-2" placeholder="Advisory title" value={docTitle} onChange={(e) => setDocTitle(e.target.value)} />
                  <Select value={docFormat} onValueChange={setDocFormat}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="markdown">Markdown</SelectItem>
                      <SelectItem value="text">Plain Text</SelectItem>
                      <SelectItem value="html">HTML</SelectItem>
                      <SelectItem value="json">JSON / STIX</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Input placeholder="Optional source URI" value={docSourceURI} onChange={(e) => setDocSourceURI(e.target.value)} />
                <Textarea
                  rows={5}
                  placeholder="Paste long-form threat advisory or incident report..."
                  value={docContent}
                  onChange={(e) => setDocContent(e.target.value)}
                />
                <Button onClick={() => void handleIngestDoc()}>Ingest &amp; Index</Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">{t("intel.searchTitle")}</CardTitle>
                <CardDescription>Full-text search across all indexed advisories returning exact [doc:X#chunk:Y] citations.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex gap-2">
                  <Input
                    placeholder="Search CVE, actor, technique, IOC, or phrase..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && void handleSearchIntel()}
                  />
                  <Button onClick={() => void handleSearchIntel()}>
                    <SearchIcon className="size-4" /> Search
                  </Button>
                </div>
                <div className="max-h-64 space-y-2 overflow-y-auto">
                  {searchResults.map((ch) => (
                    <div key={`${ch.document_id}-${ch.seq}`} className="rounded-md border p-2.5 text-xs">
                      <div className="mb-1 flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-primary">{ch.citation}</span>
                        <span className="truncate text-muted-foreground">{ch.document_title || `Doc #${ch.document_id}`} · {ch.section_title}</span>
                      </div>
                      <p className="line-clamp-4 whitespace-pre-wrap text-muted-foreground">{ch.content}</p>
                    </div>
                  ))}
                  {searchResults.length === 0 && (
                    <p className="py-8 text-center text-muted-foreground text-xs">Run a query to inspect source-linked chunks.</p>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">{t("intel.auditTitle")}</CardTitle>
                <CardDescription>{t("intel.auditDesc")}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                <Textarea
                  rows={3}
                  placeholder="Initial access exploited CVE-2026-44102 [doc:1#chunk:1] followed by persistence [doc:1#chunk:2]."
                  value={citeText}
                  onChange={(e) => setCiteText(e.target.value)}
                />
                <div className="flex items-center gap-2">
                  <Button size="sm" onClick={() => void handleVerifyCitations()}>
                    Verify Citations
                  </Button>
                  {citeAudit && (
                    <Pill
                      text={
                        citeAudit.grounded
                          ? `Grounded (${citeAudit.valid.length} valid)`
                          : `Ungrounded (${citeAudit.invalid.length} invalid / ${citeAudit.valid.length} valid)`
                      }
                      cls={citeAudit.grounded ? GRADE_STYLE.A : GRADE_STYLE.F}
                    />
                  )}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">{t("intel.timelineTitle")}</CardTitle>
                <CardDescription>{t("intel.timelineDesc")}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                <Input placeholder="Timeline title" value={tlTitle} onChange={(e) => setTlTitle(e.target.value)} />
                {tlEvents.map((ev, idx) => (
                  <div key={idx} className="grid gap-1.5 sm:grid-cols-4">
                    <Input
                      placeholder="YYYY-MM-DD"
                      value={ev.timestamp}
                      onChange={(e) => {
                        const copy = [...tlEvents];
                        copy[idx] = { ...copy[idx], timestamp: e.target.value };
                        setTlEvents(copy);
                      }}
                    />
                    <Input
                      className="sm:col-span-2"
                      placeholder="Event summary"
                      value={ev.summary}
                      onChange={(e) => {
                        const copy = [...tlEvents];
                        copy[idx] = { ...copy[idx], summary: e.target.value };
                        setTlEvents(copy);
                      }}
                    />
                    <Input
                      placeholder="[doc:1#chunk:1]"
                      value={ev.citations.join(", ")}
                      onChange={(e) => {
                        const copy = [...tlEvents];
                        copy[idx] = {
                          ...copy[idx],
                          citations: e.target.value
                            .split(",")
                            .map((s) => s.trim())
                            .filter(Boolean),
                        };
                        setTlEvents(copy);
                      }}
                    />
                  </div>
                ))}
                <div className="flex gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setTlEvents([...tlEvents, { timestamp: new Date().toISOString().slice(0, 10), summary: "", citations: [] }])}
                  >
                    <PlusIcon className="size-3.5" /> Add Event
                  </Button>
                  <Button size="sm" onClick={() => void handleSaveTimeline()}>
                    Save Timeline
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between pb-3">
              <div>
                <CardTitle className="text-base">Indexed Advisories ({docs.length}) &amp; Timelines ({timelines.length})</CardTitle>
                <CardDescription>Route extracted IOCs directly into Threat Intel Hub under a registered source.</CardDescription>
              </div>
              {sources.length > 0 && (
                <Select value={iocSourceId} onValueChange={setIocSourceId}>
                  <SelectTrigger className="w-52">
                    <SelectValue placeholder="Target Threat Intel source" />
                  </SelectTrigger>
                  <SelectContent>
                    {sources.map((s) => (
                      <SelectItem key={s.id} value={String(s.id)}>
                        {s.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Title</TableHead>
                    <TableHead>Size / Chunks</TableHead>
                    <TableHead>Indicators</TableHead>
                    <TableHead>Taint</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {docs.map((d) => (
                    <TableRow key={d.id}>
                      <TableCell>
                        <div className="font-medium text-sm">{d.title}</div>
                        <div className="font-mono text-muted-foreground text-xs">{d.format} · {d.content_sha256.slice(0, 12)}</div>
                      </TableCell>
                      <TableCell className="text-xs">
                        ~{d.token_estimate.toLocaleString()} tok · {d.chunk_count} chunks
                      </TableCell>
                      <TableCell className="text-xs">{d.indicators.length} extracted</TableCell>
                      <TableCell>
                        {d.tainted_chunks > 0 ? <Pill text={`${d.tainted_chunks} tainted`} cls={GRADE_STYLE.F} /> : <Pill text="clean" cls={GRADE_STYLE.A} />}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button size="sm" variant="outline" onClick={() => void handleExtractIOCs(d.id)}>
                          Send IOCs to Hub
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                  {docs.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        No threat advisories indexed yet.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 5. Compliance & CycloneDX SBOM */}
        <TabsContent value="compliance" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
              <div>
                <CardTitle className="text-base">{t("compliance.postureTitle")}</CardTitle>
                <CardDescription>
                  {posture ? `SHA-256 Digest: ${posture.report_sha256.slice(0, 24)}…` : "Live executive posture across SAST, binary hardening, patches, and SBOM."}
                </CardDescription>
              </div>
              <Button asChild size="sm" variant="outline">
                <a href={api.analysisComplianceMarkdownUrl()} download="artex-appsec-posture.md">
                  <DownloadIcon className="size-4" /> {t("compliance.downloadMd")}
                </a>
              </Button>
            </CardHeader>
            <CardContent className="space-y-4">
              {posture ? (
                <>
                  <div className="grid gap-3 sm:grid-cols-4">
                    <div className="rounded-lg border p-3">
                      <div className="text-muted-foreground text-xs">Overall Posture</div>
                      <div className="mt-1 flex items-center gap-2 font-bold text-2xl">
                        {posture.overall_score}/100 <Pill text={`Grade ${posture.grade}`} cls={GRADE_STYLE[posture.grade]} />
                      </div>
                    </div>
                    <div className="rounded-lg border p-3">
                      <div className="text-muted-foreground text-xs">Release Gate</div>
                      <div className="mt-1">
                        <Pill text={posture.gate.verdict.toUpperCase()} cls={GATE_STYLE[posture.gate.verdict]} />
                      </div>
                      <div className="mt-1 text-muted-foreground text-xs">{posture.gate.reasons[0]}</div>
                    </div>
                    <div className="rounded-lg border p-3">
                      <div className="text-muted-foreground text-xs">Active SAST Issues</div>
                      <div className="mt-1 font-bold text-2xl">{posture.active_issues}</div>
                      <div className="text-muted-foreground text-xs">
                        {posture.by_severity.critical ?? 0} crit · {posture.by_severity.high ?? 0} high
                      </div>
                    </div>
                    <div className="rounded-lg border p-3">
                      <div className="text-muted-foreground text-xs">Binary Hardening &amp; Patches</div>
                      <div className="mt-1 font-bold text-2xl">{posture.average_hardening}/100</div>
                      <div className="text-muted-foreground text-xs">
                        {posture.patch_metrics.approved}/{posture.patch_metrics.total} patches approved
                      </div>
                    </div>
                  </div>

                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>ASVS Chapter</TableHead>
                        <TableHead>Control Area</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Issues</TableHead>
                        <TableHead>CWEs</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {posture.asvs_chapters.map((ch) => (
                        <TableRow key={ch.chapter_id}>
                          <TableCell className="font-mono font-medium text-xs">{ch.chapter_id}</TableCell>
                          <TableCell className="text-sm">{ch.title}</TableCell>
                          <TableCell>
                            <Pill text={ch.status.toUpperCase()} cls={GATE_STYLE[ch.status]} />
                          </TableCell>
                          <TableCell className="text-xs">
                            {ch.issue_count} ({ch.high_plus} high+)
                          </TableCell>
                          <TableCell className="font-mono text-xs">{ch.cwes.join(", ") || "—"}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </>
              ) : (
                <p className="py-6 text-center text-muted-foreground text-sm">Loading compliance posture...</p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">{t("compliance.sbomTitle")}</CardTitle>
              <CardDescription>{t("compliance.sbomDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="space-y-2 rounded-md border p-3">
                  <div className="font-medium text-sm">Generate from Repository</div>
                  <div className="flex gap-2">
                    <Input placeholder="Repo directory" value={sbomRepo} onChange={(e) => setSbomRepo(e.target.value)} />
                    <Input className="w-40" placeholder="Project name" value={sbomName} onChange={(e) => setSbomName(e.target.value)} />
                    <Button onClick={() => void handleGenerateSBOM()}>Generate</Button>
                  </div>
                </div>
                <div className="space-y-2 rounded-md border p-3">
                  <div className="font-medium text-sm">Import CycloneDX JSON</div>
                  <Textarea rows={2} className="font-mono text-xs" placeholder='{"bomFormat":"CycloneDX","specVersion":"1.5",...}' value={sbomRaw} onChange={(e) => setSbomRaw(e.target.value)} />
                  <Button variant="secondary" size="sm" onClick={() => void handleImportSBOM()}>
                    Import SBOM
                  </Button>
                </div>
              </div>

              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Project</TableHead>
                    <TableHead>Format</TableHead>
                    <TableHead>Components</TableHead>
                    <TableHead>Ecosystems</TableHead>
                    <TableHead>Vulnerabilities</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sboms.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell className="font-medium text-sm">{s.project_name}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {s.bom_format} {s.spec_version} ({s.source_kind})
                      </TableCell>
                      <TableCell className="text-xs">{s.component_count}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {Object.entries(s.summary?.by_ecosystem ?? {})
                          .map(([k, v]) => `${k}:${v}`)
                          .join(" · ") || "—"}
                      </TableCell>
                      <TableCell className="text-xs">{s.vulnerability_count}</TableCell>
                    </TableRow>
                  ))}
                  {sboms.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-6 text-center text-muted-foreground text-sm">
                        No CycloneDX SBOMs recorded yet.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
              <div>
                <CardTitle className="text-base">{t("compliance.proofTitle")}</CardTitle>
                <CardDescription>{t("compliance.proofDesc")}</CardDescription>
              </div>
              {latestProof && (
                <Button asChild size="sm" variant="outline">
                  <a href={api.analysisExecutionProofMarkdownUrl(latestProof.id)} target="_blank" rel="noreferrer">
                    <DownloadIcon className="size-3.5" /> {t("compliance.downloadProofMd")}
                  </a>
                </Button>
              )}
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap gap-2">
                <Input
                  className="max-w-xs"
                  placeholder="Project name (optional)"
                  value={proofProject}
                  onChange={(e) => setProofProject(e.target.value)}
                />
                <Input
                  className="max-w-md"
                  placeholder="Target repo directory (for Git & grounding verification)"
                  value={proofRepo}
                  onChange={(e) => setProofRepo(e.target.value)}
                />
                <Button onClick={() => void handleGenerateProof()} disabled={proofBusy}>
                  <ClipboardCheckIcon className="size-4" />
                  {proofBusy ? "Generating..." : t("compliance.generateProofBtn")}
                </Button>
              </div>

              {latestProof ? (
                <div className="space-y-3">
                  <div className="grid gap-3 sm:grid-cols-4">
                    <div className="rounded-lg border p-3">
                      <div className="text-muted-foreground text-xs">Capabilities Executed</div>
                      <div className="mt-1 font-bold text-xl">
                        {latestProof.executed_count}/{latestProof.applicable_count}
                      </div>
                      <div className="text-muted-foreground text-xs">{latestProof.capability_coverage_pct}% coverage</div>
                    </div>
                    <div className="rounded-lg border p-3">
                      <div className="text-muted-foreground text-xs">On-Disk Grounding</div>
                      <div className="mt-1 font-bold text-xl">{latestProof.grounding_pct}%</div>
                      <div className="text-muted-foreground text-xs">
                        {latestProof.report.grounding.grounded_files}/{latestProof.report.grounding.total_findings} files verified
                      </div>
                    </div>
                    <div className="rounded-lg border p-3">
                      <div className="text-muted-foreground text-xs">Audit Hash-Chain</div>
                      <div className="mt-1">
                        <Pill
                          text={latestProof.audit_chain_verified ? "VERIFIED" : "UNVERIFIED"}
                          cls={latestProof.audit_chain_verified ? GRADE_STYLE.A : GRADE_STYLE.D}
                        />
                      </div>
                      <div className="mt-1 text-muted-foreground text-xs">
                        {latestProof.report.audit_chain_event_count} events checked
                      </div>
                    </div>
                    <div className="rounded-lg border p-3">
                      <div className="text-muted-foreground text-xs">Proof SHA-256 Digest</div>
                      <div className="mt-1 break-all font-mono text-xs">{latestProof.proof_sha256.slice(0, 24)}…</div>
                      <div className="text-muted-foreground text-xs">
                        {latestProof.git_commit_sha ? `HEAD ${latestProof.git_commit_sha.slice(0, 10)}` : "No Git repo bound"}
                      </div>
                    </div>
                  </div>

                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Capability</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Evidence</TableHead>
                        <TableHead>Details</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {latestProof.report.capabilities.map((cap) => {
                        const cls =
                          cap.status === "EXECUTED"
                            ? GRADE_STYLE.A
                            : cap.status === "PARTIAL"
                              ? GRADE_STYLE.C
                              : cap.status === "NOT_APPLICABLE"
                                ? "bg-slate-500/15 text-slate-600 dark:text-slate-400"
                                : GRADE_STYLE.F;
                        return (
                          <TableRow key={cap.id}>
                            <TableCell className="font-medium text-sm">{cap.name}</TableCell>
                            <TableCell>
                              <Pill text={cap.status} cls={cls} />
                            </TableCell>
                            <TableCell className="font-mono text-xs">{cap.evidence_count}</TableCell>
                            <TableCell className="text-muted-foreground text-xs">{cap.detail}</TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>

                  {(latestProof.report.manual_checks?.length ?? 0) > 0 && (
                    <div className="rounded-md border p-3">
                      <div className="mb-1.5 font-medium text-xs">Manual Verification Checklist</div>
                      <ul className="space-y-1 font-mono text-muted-foreground text-xs">
                        {latestProof.report.manual_checks.map((ch, idx) => (
                          <li key={idx}>• {ch}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <p className="py-4 text-center text-muted-foreground text-sm">
                  No execution proof generated yet. Click &ldquo;{t("compliance.generateProofBtn")}&rdquo; to sign a tamper-evident capability coverage certificate.
                </p>
              )}
            </CardContent>
          </Card>

          {/* Incremental Content-Hash Audit Cache & 1..3 Trial Benchmarks */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Incremental Content-Hash Audit Cache &amp; Multi-Trial Benchmarks (1–3 Runs)</CardTitle>
              <CardDescription>
                Unchanged files in <code className="font-mono">incremental</code> mode reuse cached findings with zero LLM calls so patch and release-gate re-verification costs pennies. Public benchmarks run in isolated <code className="font-mono">benchmark:trial:1..3</code> namespaces without touching the production cache.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {cacheStats && (
                <div className="grid gap-3 sm:grid-cols-4">
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">Incremental Cache Entries</div>
                    <div className="mt-1 font-bold text-xl">{cacheStats.incremental_entries}</div>
                  </div>
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">Benchmark Trial Entries</div>
                    <div className="mt-1 font-bold text-xl">{cacheStats.benchmark_entries}</div>
                  </div>
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">Distinct Models Cached</div>
                    <div className="mt-1 font-bold text-xl">{cacheStats.distinct_models}</div>
                  </div>
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">Recorded Cached Spend</div>
                    <div className="mt-1 font-bold text-xl">${cacheStats.total_cached_cost_usd.toFixed(4)}</div>
                  </div>
                </div>
              )}

              <div className="grid gap-2 sm:grid-cols-5">
                <Input
                  className="sm:col-span-2"
                  placeholder="Any local Git repository path"
                  value={deltaRepo}
                  onChange={(e) => setDeltaRepo(e.target.value)}
                />
                <Input
                  placeholder="Model ID (e.g. deepseek-flash)"
                  value={deltaModel}
                  onChange={(e) => setDeltaModel(e.target.value)}
                />
                <Select value={deltaMode} onValueChange={(v) => setDeltaMode(v as "incremental" | "benchmark")}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="incremental">Incremental (0-call cache)</SelectItem>
                    <SelectItem value="benchmark">Benchmark Trial (1–3)</SelectItem>
                  </SelectContent>
                </Select>
                <div className="flex gap-2">
                  {deltaMode === "benchmark" && (
                    <Select value={deltaTrial} onValueChange={setDeltaTrial}>
                      <SelectTrigger className="w-24">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="1">Trial 1</SelectItem>
                        <SelectItem value="2">Trial 2</SelectItem>
                        <SelectItem value="3">Trial 3</SelectItem>
                      </SelectContent>
                    </Select>
                  )}
                  <Button onClick={() => void handlePlanDelta()} disabled={deltaBusy} className="w-full">
                    {deltaBusy ? "Planning..." : "Plan Delta"}
                  </Button>
                </div>
              </div>

              {deltaPlan && (
                <div className="rounded-lg border p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-semibold">
                      {deltaPlan.namespace} · {deltaPlan.model} · {deltaPlan.git_commit_sha ? `HEAD ${deltaPlan.git_commit_sha.slice(0, 10)}` : deltaPlan.repo_dir}
                    </span>
                    <Pill
                      text={`${deltaPlan.hit_count}/${deltaPlan.total_files} cache hits (${deltaPlan.cache_hit_rate_pct}%) · ${deltaPlan.miss_count} misses`}
                      cls={deltaPlan.miss_count === 0 ? GRADE_STYLE.A : GRADE_STYLE.C}
                    />
                  </div>
                </div>
              )}

              {benchAggs.length > 0 && (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Project</TableHead>
                      <TableHead>Model</TableHead>
                      <TableHead>Trials</TableHead>
                      <TableHead>Findings (Mean ± SD)</TableHead>
                      <TableHead>Witness TP%</TableHead>
                      <TableHead>Patch pass@1</TableHead>
                      <TableHead>Cost USD (Mean)</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {benchAggs.map((a) => (
                      <TableRow key={a.aggregate_sha256}>
                        <TableCell className="font-medium text-xs">{a.project_name}</TableCell>
                        <TableCell className="font-mono text-xs">{a.model}</TableCell>
                        <TableCell className="font-mono text-xs">{a.trial_count}/{a.max_trials_allowed}</TableCell>
                        <TableCell className="font-mono text-xs">
                          {a.findings.mean.toFixed(1)} ± {a.findings.std_dev.toFixed(1)}
                        </TableCell>
                        <TableCell className="font-mono text-xs">{a.witness_confirmed_pct.mean.toFixed(1)}%</TableCell>
                        <TableCell className="font-mono text-xs">{a.patch_pass_rate_pct.mean.toFixed(1)}%</TableCell>
                        <TableCell className="font-mono text-xs">${a.cost_usd.mean.toFixed(4)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          {/* Safe Defensive Witness Verification (Red -> Green False-Positive Filter) */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Safe Defensive Witness Verification (Red → Green False-Positive Filter)</CardTitle>
              <CardDescription>
                Runs local defensive security unit tests inside temporary detached Git worktrees (base repo untouched, secrets stripped, zero live host traffic) to prove findings are real (<code className="font-mono">CONFIRMED</code> / <code className="font-mono">VERIFIED_FIXED</code>) or automatically dismiss noise (<code className="font-mono">DISMISSED_MITIGATED</code>).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {witnessSummary && (
                <div className="grid gap-3 sm:grid-cols-5">
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">Evaluated</div>
                    <div className="mt-1 font-bold text-xl">{witnessSummary.total_evaluated}</div>
                  </div>
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">Confirmed (Red)</div>
                    <div className="mt-1 font-bold text-orange-600 text-xl">{witnessSummary.confirmed_count}</div>
                  </div>
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">Verified Fixed (Red→Green)</div>
                    <div className="mt-1 font-bold text-emerald-600 text-xl">{witnessSummary.verified_fixed_count}</div>
                  </div>
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">False Positives Dismissed</div>
                    <div className="mt-1 font-bold text-sky-600 text-xl">{witnessSummary.dismissed_count}</div>
                  </div>
                  <div className="rounded-lg border p-3">
                    <div className="text-muted-foreground text-xs">Verified True-Positive %</div>
                    <div className="mt-1 font-bold text-xl">{witnessSummary.true_positive_rate_pct}%</div>
                  </div>
                </div>
              )}

              <div className="grid gap-2 sm:grid-cols-3">
                <Input
                  placeholder="Target repository path"
                  value={witnessRepo}
                  onChange={(e) => setWitnessRepo(e.target.value)}
                />
                <Input
                  placeholder="Witness test path (e.g. auth_witness_test.go or auth.test.ts)"
                  value={witnessTestFile}
                  onChange={(e) => setWitnessTestFile(e.target.value)}
                />
                <Input
                  placeholder="Finding reference (optional, e.g. D1-01)"
                  value={witnessFindingRef}
                  onChange={(e) => setWitnessFindingRef(e.target.value)}
                />
              </div>
              <Textarea
                rows={4}
                className="font-mono text-xs"
                placeholder="Paste self-contained defensive security unit test code (runs only inside isolated temp worktree)..."
                value={witnessTestCode}
                onChange={(e) => setWitnessTestCode(e.target.value)}
              />
              <Textarea
                rows={3}
                className="font-mono text-xs"
                placeholder="Optional candidate unified diff for full Red -> Green VERIFIED_FIXED check..."
                value={witnessDiff}
                onChange={(e) => setWitnessDiff(e.target.value)}
              />
              <Button onClick={() => void handleRunWitness()} disabled={witnessBusy}>
                <PlayIcon className="size-4" />
                {witnessBusy ? "Running Isolated Witness Test..." : "Run Defensive Witness Test"}
              </Button>

              {witnessRuns.length > 0 && (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Finding</TableHead>
                      <TableHead>Test File</TableHead>
                      <TableHead>Ecosystem</TableHead>
                      <TableHead>Verdict</TableHead>
                      <TableHead>Witness SHA-256</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {witnessRuns.slice(0, 15).map((wr) => {
                      const vCls =
                        wr.result.verdict === "VERIFIED_FIXED"
                          ? GRADE_STYLE.A
                          : wr.result.verdict === "CONFIRMED"
                            ? GRADE_STYLE.F
                            : wr.result.verdict === "DISMISSED_MITIGATED"
                              ? "bg-sky-500/15 text-sky-600 dark:text-sky-400"
                              : GRADE_STYLE.C;
                      return (
                        <TableRow key={wr.id}>
                          <TableCell className="font-mono text-xs">{wr.result.finding_ref || `#${wr.id}`}</TableCell>
                          <TableCell className="font-mono text-xs">{wr.result.test_file_path}</TableCell>
                          <TableCell className="text-xs">{wr.result.ecosystem}</TableCell>
                          <TableCell>
                            <Pill text={wr.result.verdict} cls={vCls} />
                          </TableCell>
                          <TableCell className="font-mono text-muted-foreground text-xs">
                            {wr.result.witness_sha256.slice(0, 16)}…
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Code Slice & Caller Modal */}
      <Dialog open={sliceOpen} onOpenChange={setSliceOpen}>
        <DialogContent className="max-w-3xl">
          <DialogHeader>
            <DialogTitle>{t("sast.sliceDialogTitle")}</DialogTitle>
          </DialogHeader>
          {sliceLoading ? (
            <p className="py-6 text-center text-muted-foreground text-sm">Loading bounded source slice...</p>
          ) : sliceData ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
                <span>
                  {sliceData.file_path} (lines {sliceData.start_line}–{sliceData.end_line})
                </span>
                {sliceData.enclosing_function && <Badge variant="secondary">fn {sliceData.enclosing_function}</Badge>}
                {sliceData.tainted && <Pill text={`TAINTED: ${sliceData.taint_reason}`} cls={GRADE_STYLE.F} />}
              </div>
              <div className="max-h-72 overflow-auto rounded-md border bg-zinc-950 p-2 font-mono text-xs text-zinc-200">
                {sliceData.lines.map((l) => (
                  <div
                    key={l.number}
                    className={`flex gap-3 whitespace-pre px-1.5 py-0.5 ${
                      l.number === sliceData.focus_line ? "bg-amber-900/50 text-amber-200" : ""
                    }`}
                  >
                    <span className="w-10 shrink-0 select-none text-right text-zinc-500">{l.number}</span>
                    <span>{l.text}</span>
                  </div>
                ))}
              </div>
              {(sliceData.callers?.length ?? 0) > 0 && (
                <div className="space-y-1.5">
                  <div className="font-medium text-xs">{t("sast.callersHeading")}</div>
                  <div className="max-h-36 space-y-1 overflow-auto rounded border p-2 font-mono text-xs">
                    {sliceData.callers?.map((c, idx) => (
                      <div key={idx} className="truncate">
                        <span className="text-primary">
                          {c.file_path}:{c.line}
                        </span>{" "}
                        — {c.text}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : null}
        </DialogContent>
      </Dialog>

      {/* Export Approved Patch to New Branch Modal */}
      <Dialog open={branchDialogOpen} onOpenChange={setBranchDialogOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("patches.exportBranchTitle")}</DialogTitle>
            <DialogDescription>{t("patches.exportBranchDesc")}</DialogDescription>
          </DialogHeader>
          {branchTargetPatch && (
            <div className="space-y-3">
              <div className="rounded-md bg-muted/60 p-2.5 text-xs">
                <div className="font-medium">
                  #{branchTargetPatch.id} — {branchTargetPatch.title}
                </div>
                <div className="mt-0.5 font-mono text-muted-foreground">{branchTargetPatch.repo_dir}</div>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="branch-name">New Branch Name (optional — leave blank to auto-generate)</Label>
                <Input
                  id="branch-name"
                  placeholder="artex/patch/gemini-helium/patch-1"
                  value={branchNameInput}
                  onChange={(e) => setBranchNameInput(e.target.value)}
                />
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="grid gap-1.5">
                  <Label htmlFor="branch-base-ref">Base Git Ref</Label>
                  <Input
                    id="branch-base-ref"
                    placeholder="HEAD"
                    value={branchBaseRefInput}
                    onChange={(e) => setBranchBaseRefInput(e.target.value)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="branch-model">Model Label (for A/B comparisons)</Label>
                  <Input
                    id="branch-model"
                    placeholder="gemini-helium or gemini-4-neon"
                    value={branchModelInput}
                    onChange={(e) => setBranchModelInput(e.target.value)}
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-1">
                <Button variant="outline" onClick={() => setBranchDialogOpen(false)} disabled={branchExporting}>
                  Cancel
                </Button>
                <Button onClick={() => void handleExportPatchBranch()} disabled={branchExporting}>
                  <GitBranchIcon className="size-3.5" />
                  {branchExporting ? "Exporting..." : t("patches.exportBranchBtn")}
                </Button>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
