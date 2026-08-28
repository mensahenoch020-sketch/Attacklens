"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, ArrowLeft, CheckCircle2, ChevronRight, CircleDot, Clock3,
  Download, FileSearch, Fingerprint, Gauge, Globe2, LayoutDashboard, Loader2,
  LockKeyhole, Menu, Pencil, Plus, Radar, SearchCode, Settings2, ShieldCheck, ShieldEllipsis,
  Trash2, TriangleAlert, X, Zap,
} from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { Slider } from "@/components/ui/slider";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Toaster } from "@/components/ui/sonner";

type Severity = "high" | "medium" | "low" | "info" | "pass";
type Finding = { id: string; title: string; severity: Severity; category: string; summary: string; evidence: string; fix: string };
type ScanResult = { target: string; finalUrl: string; scannedAt: string; durationMs: number; statusCode: number; score: number; grade: string; findings: Finding[]; checksRun: number; responseSize: number };
type ActiveResult = { scannedAt: string; durationMs: number; requestsMade: number; endpoints: string[]; findings: Finding[] };
type LoadResult = { testedAt: string; total: number; successful: number; failed: number; p50Ms: number; p95Ms: number; requestsPerSecond: number; statusCodes: Record<string, number> };
type Project = {
  id: string; name: string; url: string; environment: "production" | "staging" | "local";
  lastResult?: ScanResult; history: ScanResult[];
  activeResult?: ActiveResult; loadResult?: LoadResult; resolvedIds?: string[];
};
type WorkspaceView = "home" | "overview" | "active" | "load";

const STORAGE_KEY = "attacklens-projects-v1";
const starterProjects: Project[] = [{ id: "oddsaura", name: "OddsAura", url: "https://oddsaura-production.up.railway.app", environment: "production", history: [] }];
const severityOrder: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3, pass: 4 };
const severityStyle: Record<Severity, string> = {
  high: "border-red-500/25 bg-red-500/10 text-red-300", medium: "border-amber-400/25 bg-amber-400/10 text-amber-200",
  low: "border-sky-400/25 bg-sky-400/10 text-sky-200", info: "border-zinc-500/30 bg-zinc-500/10 text-zinc-300",
  pass: "border-emerald-400/25 bg-emerald-400/10 text-emerald-300",
};
const countSeverity = (findings: Finding[], severity: Severity) => findings.filter((f) => f.severity === severity).length;
const normalizeUrl = (value: string) => { const v = value.trim(); return v && !/^https?:\/\//i.test(v) ? `https://${v}` : v; };
const formatDate = (value?: string) => value ? new Intl.DateTimeFormat("en", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(value)) : "Not scanned yet";

export default function Home() {
  const [projects, setProjects] = useState<Project[]>(starterProjects);
  const [activeId, setActiveId] = useState("oddsaura");
  const [ready, setReady] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanStep, setScanStep] = useState("Preparing secure connection");
  const [scanProgress, setScanProgress] = useState(0);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [mobileMenu, setMobileMenu] = useState(false);
  const [newName, setNewName] = useState("");
  const [newUrl, setNewUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [view, setView] = useState<WorkspaceView>("home");
  const [settingsOpen, setSettingsOpen] = useState(false);

  useEffect(() => {
    const hydrate = window.setTimeout(() => {
      try {
        const saved = localStorage.getItem(STORAGE_KEY);
        if (saved) { const parsed = JSON.parse(saved) as Project[]; if (Array.isArray(parsed) && parsed.length) { setProjects(parsed); setActiveId(parsed[0].id); } }
      } catch { /* Ignore a corrupt local cache. */ }
      setReady(true);
    }, 0);
    return () => window.clearTimeout(hydrate);
  }, []);
  useEffect(() => { if (ready) localStorage.setItem(STORAGE_KEY, JSON.stringify(projects)); }, [projects, ready]);

  const project = projects.find((p) => p.id === activeId) ?? projects[0];
  const result = project?.lastResult;
  const sortedFindings = useMemo(() => {
    const list = [...(result?.findings ?? [])].sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);
    return filter === "all" ? list : list.filter((f) => f.severity === filter);
  }, [result, filter]);

  function updateProject(updates: Partial<Project>) {
    setProjects((items) => items.map((item) => item.id === project.id ? { ...item, ...updates } : item));
  }

  function deleteProject() {
    if (projects.length === 1) return toast.error("Keep at least one website project.");
    const remaining = projects.filter((item) => item.id !== project.id);
    setProjects(remaining); setActiveId(remaining[0].id); setSettingsOpen(false); setView("home");
    toast.success(`${project.name} was removed from this device.`);
  }

  function addProject() {
    const url = normalizeUrl(newUrl);
    if (!newName.trim() || !url) return toast.error("Add a project name and website address.");
    if (!authorized) return toast.error("Confirm that you own or are authorized to test this website.");
    try { new URL(url); } catch { return toast.error("Enter a valid website address."); }
    const next: Project = { id: `${Date.now()}`, name: newName.trim(), url, environment: "production", history: [], resolvedIds: [] };
    setProjects((items) => [...items, next]); setActiveId(next.id); setNewName(""); setNewUrl(""); setAuthorized(false); setDialogOpen(false);
    toast.success(`${next.name} is ready to scan.`);
  }

  async function runScan() {
    if (!project || scanning) return;
    setScanning(true); setScanProgress(12); setScanStep("Opening a controlled connection");
    const timers = [
      window.setTimeout(() => { setScanProgress(34); setScanStep("Inspecting transport and response headers"); }, 450),
      window.setTimeout(() => { setScanProgress(58); setScanStep("Reviewing cookies, forms and browser protections"); }, 1050),
      window.setTimeout(() => { setScanProgress(78); setScanStep("Checking public security files"); }, 1700),
    ];
    try {
      const response = await fetch("/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: project.url, mode: "passive" }) });
      const payload = await response.json() as ScanResult & { error?: string };
      if (!response.ok) throw new Error(payload.error || "The scan could not finish.");
      setScanProgress(100); setScanStep("Report ready");
      setProjects((items) => items.map((item) => item.id === project.id ? { ...item, lastResult: payload, history: [payload, ...item.history].slice(0, 10) } : item));
      toast.success(`Scan complete — ${payload.grade} security grade.`);
    } catch (error) { toast.error(error instanceof Error ? error.message : "The scan could not finish."); }
    finally { timers.forEach(window.clearTimeout); window.setTimeout(() => { setScanning(false); setScanProgress(0); }, 500); }
  }

  function exportReport() {
    if (!project || !result) return;
    const blob = new Blob([JSON.stringify({ project: project.name, ...result }, null, 2)], { type: "application/json" });
    const href = URL.createObjectURL(blob); const link = document.createElement("a"); link.href = href;
    link.download = `${project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-security-report.json`; link.click(); URL.revokeObjectURL(href);
    toast.success("Security report downloaded.");
  }

  function toggleResolved(id: string) {
    const current = project.resolvedIds ?? [];
    updateProject({ resolvedIds: current.includes(id) ? current.filter((item) => item !== id) : [...current, id] });
  }

  function goBack() {
    setView("home");
    setMobileMenu(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  if (!project) return null;
  return <div className="min-h-screen bg-[#070908] text-zinc-100">
    <Toaster position="top-right" />
    <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(circle_at_75%_-10%,rgba(52,211,153,0.09),transparent_34%)]" />
    <header className="sticky top-0 z-40 flex h-16 items-center justify-between border-b border-white/8 bg-[#090c0b]/90 px-4 backdrop-blur-xl lg:hidden">
      <div className="flex items-center gap-2"><Button variant="ghost" size="sm" onClick={goBack} className="px-2 text-zinc-300"><ArrowLeft className="size-4" /> Home</Button><Brand /></div><Button variant="ghost" size="icon" onClick={() => setMobileMenu(true)} className="text-zinc-300"><Menu className="size-5" /><span className="sr-only">Open navigation</span></Button>
    </header>
    <aside className="fixed inset-y-0 left-0 z-40 hidden w-[268px] border-r border-white/8 bg-[#090c0b] lg:flex lg:flex-col"><div className="flex h-20 items-center gap-1 px-3"><Button variant="ghost" size="sm" onClick={goBack} className="px-2 text-zinc-500 hover:text-white"><ArrowLeft className="size-4" /> Home</Button><Brand /></div><SidebarContent projects={projects} activeId={activeId} setActiveId={(id) => { setActiveId(id); setView("overview"); }} onAdd={() => setDialogOpen(true)} view={view} setView={setView} /></aside>
    {mobileMenu && <div className="fixed inset-0 z-50 lg:hidden"><button aria-label="Close navigation" className="absolute inset-0 bg-black/70" onClick={() => setMobileMenu(false)} /><aside className="absolute inset-y-0 left-0 flex w-[86%] max-w-[310px] flex-col border-r border-white/10 bg-[#090c0b] shadow-2xl"><div className="flex h-16 items-center justify-between px-5"><Brand /><Button variant="ghost" size="icon" onClick={() => setMobileMenu(false)}><X className="size-5" /></Button></div><SidebarContent projects={projects} activeId={activeId} setActiveId={(id) => { setActiveId(id); setView("overview"); setMobileMenu(false); }} onAdd={() => { setMobileMenu(false); setDialogOpen(true); }} view={view} setView={(next) => { setView(next); setMobileMenu(false); }} /></aside></div>}

    <main className="relative lg:ml-[268px]"><div className="mx-auto max-w-[1480px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
      <section className="mb-7 flex flex-col gap-5 xl:flex-row xl:items-end xl:justify-between"><div>{view !== "home" && <Button variant="ghost" size="sm" onClick={goBack} className="mb-3 -ml-2 text-emerald-300 hover:bg-emerald-400/10 hover:text-emerald-200"><ArrowLeft className="size-4" /> Back to dashboard home</Button>}<div className="mb-3 flex flex-wrap items-center gap-2 text-xs text-zinc-500">{view === "home" ? <><span>Dashboard</span><Badge variant="outline" className="ml-1 border-emerald-400/20 bg-emerald-400/5 text-emerald-300"><CircleDot className="size-2.5 fill-current" /> {projects.length} website{projects.length === 1 ? "" : "s"}</Badge></> : <><span>Projects</span><ChevronRight className="size-3" /><span className="text-zinc-300">{project.name}</span><Badge variant="outline" className="ml-1 border-emerald-400/20 bg-emerald-400/5 text-emerald-300"><CircleDot className="size-2.5 fill-current" /> {project.environment}</Badge></>}</div><h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">{view === "home" ? "Dashboard home" : view === "overview" ? "Security overview" : view === "active" ? "Active security tests" : "Controlled load test"}</h1><p className="mt-2 max-w-2xl text-sm leading-6 text-zinc-400">{view === "home" ? "See every website, its latest score and the problems that still need attention." : <>{view === "overview" ? "A non-destructive outside view of" : view === "active" ? "Deeper controlled checks for" : "A bounded resilience check for"} <span className="font-mono text-zinc-300">{project.url}</span></>}</p></div><div className="flex flex-wrap gap-2">{view === "home" ? <Button onClick={() => setDialogOpen(true)} className="bg-emerald-400 text-black hover:bg-emerald-300"><Plus className="size-4" /> Add website</Button> : <><Button variant="outline" onClick={() => setSettingsOpen(true)} className="border-white/10 bg-white/[0.03] text-zinc-200"><Settings2 className="size-4" /> Project</Button>{view === "overview" && result && <Button variant="outline" onClick={exportReport} className="border-white/10 bg-white/[0.03] text-zinc-200 hover:bg-white/[0.07]"><Download className="size-4" /> Export report</Button>}{view === "overview" && <Button onClick={runScan} disabled={scanning} className="bg-emerald-400 text-[#06110c] hover:bg-emerald-300">{scanning ? <Loader2 className="size-4 animate-spin" /> : <Radar className="size-4" />}{scanning ? "Scanning…" : result ? "Scan again" : "Run first scan"}</Button>}</>}</div></section>
      {scanning && view === "overview" && <section className="mb-6 overflow-hidden rounded-2xl border border-emerald-400/20 bg-emerald-400/[0.04] p-5"><div className="flex items-center justify-between gap-4"><div className="flex items-center gap-3"><Loader2 className="size-5 animate-spin text-emerald-300" /><div><p className="text-sm font-medium text-white">Passive scan in progress</p><p className="mt-0.5 text-xs text-zinc-400">{scanStep}</p></div></div><span className="font-mono text-sm text-emerald-300">{scanProgress}%</span></div><Progress value={scanProgress} className="mt-4 h-1.5 bg-white/8 [&_[data-slot=progress-indicator]]:bg-emerald-400" /></section>}
      {view === "home" ? <DashboardHome projects={projects} onOpen={(id) => { setActiveId(id); setView("overview"); }} onAdd={() => setDialogOpen(true)} /> : view === "overview" ? (result ? <Dashboard project={project} result={result} findings={sortedFindings} filter={filter} setFilter={setFilter} toggleResolved={toggleResolved} /> : <EmptyDashboard runScan={runScan} />) : view === "active" ? <ActiveTests project={project} updateProject={updateProject} /> : <LoadTests project={project} updateProject={updateProject} />}
    </div></main>

    <Dialog open={dialogOpen} onOpenChange={setDialogOpen}><DialogContent className="border-white/10 bg-[#111513] text-zinc-100 sm:max-w-md"><DialogHeader><DialogTitle>Add a website</DialogTitle><DialogDescription className="text-zinc-400">Create a separate security project for a website you control.</DialogDescription></DialogHeader><div className="space-y-4 py-2"><div className="space-y-2"><Label htmlFor="project-name">Project name</Label><Input id="project-name" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="Bloomtide" className="border-white/10 bg-black/20" /></div><div className="space-y-2"><Label htmlFor="project-url">Website address</Label><Input id="project-url" value={newUrl} onChange={(e) => setNewUrl(e.target.value)} placeholder="https://example.com" className="border-white/10 bg-black/20" /></div><label className="flex cursor-pointer items-start gap-3 rounded-xl border border-white/8 bg-white/[0.025] p-3.5"><Checkbox checked={authorized} onCheckedChange={(checked) => setAuthorized(checked === true)} className="mt-0.5 border-zinc-500 data-[state=checked]:border-emerald-400 data-[state=checked]:bg-emerald-400 data-[state=checked]:text-black" /><span className="text-xs leading-5 text-zinc-400">I own this website or have clear permission to test it.</span></label></div><DialogFooter><Button variant="ghost" onClick={() => setDialogOpen(false)}>Cancel</Button><Button onClick={addProject} className="bg-emerald-400 text-black hover:bg-emerald-300">Add website</Button></DialogFooter></DialogContent></Dialog>
    <ProjectSettings key={project.id} open={settingsOpen} setOpen={setSettingsOpen} project={project} updateProject={updateProject} deleteProject={deleteProject} />
  </div>;
}

function Brand() { return <div className="flex items-center gap-3"><div className="grid size-9 place-items-center rounded-xl border border-emerald-400/25 bg-emerald-400/10"><ShieldEllipsis className="size-5 text-emerald-300" /></div><div><p className="font-semibold tracking-tight text-white">AttackLens</p><p className="text-[10px] uppercase tracking-[0.2em] text-zinc-500">Private security lab</p></div></div>; }

function SidebarContent({ projects, activeId, setActiveId, onAdd, view, setView }: { projects: Project[]; activeId: string; setActiveId: (id: string) => void; onAdd: () => void; view: WorkspaceView; setView: (view: WorkspaceView) => void }) {
  const nav = [
    { id: "home" as const, label: "Dashboard home", icon: LayoutDashboard, badge: null },
    { id: "overview" as const, label: "Website overview", icon: Globe2, badge: null },
    { id: "active" as const, label: "Active tests", icon: SearchCode, badge: "VERIFIED" },
    { id: "load" as const, label: "Load tests", icon: Activity, badge: "BOUNDED" },
  ];
  return <div className="flex min-h-0 flex-1 flex-col px-4 pb-5"><nav className="space-y-1">{nav.map(({ id, label, icon: Icon, badge }) => <button key={id} onClick={() => setView(id)} className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-sm transition ${view === id ? "bg-emerald-400/10 font-medium text-emerald-200" : "text-zinc-500 hover:bg-white/[0.03] hover:text-zinc-300"}`}><Icon className="size-4" /> {label}{badge && <Badge variant="outline" className="ml-auto border-white/10 text-[8px] text-zinc-500">{badge}</Badge>}</button>)}</nav><Separator className="my-5 bg-white/8" /><div className="mb-2 flex items-center justify-between px-2"><p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-zinc-600">Your websites</p><Button variant="ghost" size="icon-xs" onClick={onAdd} className="text-zinc-400 hover:text-emerald-300"><Plus className="size-3.5" /></Button></div><div className="space-y-1 overflow-y-auto">{projects.map((p) => <button key={p.id} onClick={() => setActiveId(p.id)} className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition ${p.id === activeId ? "bg-white/[0.06] text-white" : "text-zinc-400 hover:bg-white/[0.03] hover:text-zinc-200"}`}><span className={`grid size-7 shrink-0 place-items-center rounded-lg border ${p.id === activeId ? "border-emerald-400/20 bg-emerald-400/10 text-emerald-300" : "border-white/8 bg-white/[0.02]"}`}><Globe2 className="size-3.5" /></span><span className="min-w-0"><span className="block truncate text-sm">{p.name}</span><span className="block truncate text-[10px] text-zinc-600">{new URL(p.url).hostname}</span></span>{p.lastResult && <span className={`ml-auto size-2 rounded-full ${p.lastResult.score >= 80 ? "bg-emerald-400" : p.lastResult.score >= 60 ? "bg-amber-400" : "bg-red-400"}`} />}</button>)}</div><Button onClick={onAdd} variant="outline" className="mt-3 border-dashed border-white/10 bg-transparent text-zinc-400 hover:border-emerald-400/30 hover:bg-emerald-400/5 hover:text-emerald-300"><Plus className="size-4" /> Add website</Button><div className="mt-auto rounded-xl border border-white/7 bg-white/[0.02] p-3"><div className="flex items-center gap-2 text-xs text-zinc-300"><LockKeyhole className="size-3.5 text-emerald-300" /> Owner-only workspace</div><p className="mt-1.5 text-[10px] leading-4 text-zinc-600">Projects and reports stay on this device.</p></div></div>;
}

function DashboardHome({ projects, onOpen, onAdd }: { projects: Project[]; onOpen: (id: string) => void; onAdd: () => void }) {
  const scanned = projects.filter((project) => project.lastResult);
  const average = scanned.length ? Math.round(scanned.reduce((sum, project) => sum + (project.lastResult?.score ?? 0), 0) / scanned.length) : 0;
  const openFindings = projects.reduce((sum, project) => sum + (project.lastResult?.findings.filter((finding) => ["high", "medium", "low"].includes(finding.severity) && !(project.resolvedIds ?? []).includes(finding.id)).length ?? 0), 0);
  const latest = [...scanned].sort((a, b) => new Date(b.lastResult?.scannedAt ?? 0).getTime() - new Date(a.lastResult?.scannedAt ?? 0).getTime()).slice(0, 4);
  return <div className="space-y-5">
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4"><Metric label="Websites" value={`${projects.length}`} sub="Saved security projects" icon={Globe2} tone="text-emerald-300" /><Metric label="Scanned" value={`${scanned.length}/${projects.length}`} sub="With a current report" icon={Radar} tone="text-sky-300" /><Metric label="Average score" value={scanned.length ? `${average}/100` : "—"} sub="Across scanned websites" icon={ShieldCheck} tone={average >= 80 ? "text-emerald-300" : average >= 60 ? "text-amber-300" : scanned.length ? "text-red-300" : "text-zinc-500"} /><Metric label="Open findings" value={`${openFindings}`} sub="High, medium and low" icon={TriangleAlert} tone={openFindings ? "text-amber-300" : "text-emerald-300"} /></div>
    <section className="rounded-2xl border border-white/8 bg-[#0d110f] p-5 sm:p-6"><div className="mb-5 flex items-center justify-between"><div><h2 className="text-sm font-medium text-white">Your websites</h2><p className="mt-1 text-xs text-zinc-500">Open a website to scan it or review its findings.</p></div><Button size="sm" variant="outline" onClick={onAdd} className="border-white/10 bg-transparent text-zinc-300"><Plus className="size-4" /> Add</Button></div><div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">{projects.map((project) => { const score = project.lastResult?.score; const risks = project.lastResult?.findings.filter((finding) => ["high", "medium", "low"].includes(finding.severity)).length ?? 0; return <button key={project.id} onClick={() => onOpen(project.id)} className="group rounded-xl border border-white/8 bg-black/15 p-4 text-left transition hover:border-emerald-400/25 hover:bg-emerald-400/[0.03]"><div className="flex items-start justify-between gap-3"><span className="grid size-9 place-items-center rounded-xl bg-white/[0.04] text-zinc-400 group-hover:bg-emerald-400/10 group-hover:text-emerald-300"><Globe2 className="size-4" /></span><span className={`font-mono text-xl font-semibold ${score === undefined ? "text-zinc-700" : score >= 80 ? "text-emerald-300" : score >= 60 ? "text-amber-300" : "text-red-300"}`}>{score ?? "—"}</span></div><p className="mt-4 font-medium text-zinc-200">{project.name}</p><p className="mt-1 truncate font-mono text-[10px] text-zinc-600">{new URL(project.url).hostname}</p><div className="mt-4 flex items-center justify-between text-[10px]"><span className="uppercase tracking-[.12em] text-zinc-600">{project.environment}</span><span className={risks ? "text-amber-300" : "text-zinc-600"}>{project.lastResult ? `${risks} finding${risks === 1 ? "" : "s"}` : "Not scanned"}</span></div></button>; })}</div></section>
    <section className="rounded-2xl border border-white/8 bg-[#0d110f] p-5 sm:p-6"><h2 className="text-sm font-medium text-white">Recent activity</h2>{latest.length ? <div className="mt-4 divide-y divide-white/7">{latest.map((project) => <button key={project.id} onClick={() => onOpen(project.id)} className="flex w-full items-center gap-3 py-3 text-left"><span className="grid size-8 place-items-center rounded-lg bg-white/[0.04]"><Radar className="size-3.5 text-zinc-400" /></span><span className="min-w-0 flex-1"><span className="block text-sm text-zinc-300">{project.name}</span><span className="block text-[10px] text-zinc-600">Scanned {formatDate(project.lastResult?.scannedAt)}</span></span><span className="font-mono text-sm text-zinc-400">{project.lastResult?.score}/100</span><ChevronRight className="size-4 text-zinc-700" /></button>)}</div> : <div className="mt-5 rounded-xl border border-dashed border-white/10 p-6 text-center"><Radar className="mx-auto size-6 text-zinc-700" /><p className="mt-2 text-xs text-zinc-500">Your scan activity will appear here.</p></div>}</section>
  </div>;
}

function EmptyDashboard({ runScan }: { runScan: () => void }) {
  const checks = [[ShieldCheck, "Security headers"], [Fingerprint, "Cookie protection"], [FileSearch, "Public exposure"], [Gauge, "Response health"]] as const;
  return <div className="grid gap-5 xl:grid-cols-[1.2fr_.8fr]"><section className="relative overflow-hidden rounded-2xl border border-white/8 bg-[#0d110f] p-6 sm:p-8"><div className="absolute -right-16 -top-16 size-56 rounded-full bg-emerald-400/5 blur-3xl" /><div className="relative max-w-xl"><div className="mb-5 grid size-12 place-items-center rounded-2xl border border-emerald-400/20 bg-emerald-400/10"><Radar className="size-6 text-emerald-300" /></div><h2 className="text-xl font-semibold text-white">See your website like an outsider</h2><p className="mt-2 text-sm leading-6 text-zinc-400">Run a real, non-destructive scan of the public website. AttackLens checks transport security, browser protections, cookies, forms, exposed details and public security files.</p><Button onClick={runScan} className="mt-6 bg-emerald-400 text-black hover:bg-emerald-300"><Radar className="size-4" /> Start passive scan</Button></div></section><section className="rounded-2xl border border-white/8 bg-[#0d110f] p-6"><p className="text-xs font-semibold uppercase tracking-[0.16em] text-zinc-500">This scan is safe for production</p><div className="mt-5 space-y-4">{checks.map(([Icon, label]) => <div key={label} className="flex items-center gap-3"><span className="grid size-8 place-items-center rounded-lg bg-white/[0.04]"><Icon className="size-4 text-zinc-400" /></span><span className="text-sm text-zinc-300">{label}</span><CheckCircle2 className="ml-auto size-4 text-zinc-700" /></div>)}</div></section></div>;
}

function Dashboard({ project, result, findings, filter, setFilter, toggleResolved }: { project: Project; result: ScanResult; findings: Finding[]; filter: Severity | "all"; setFilter: (v: Severity | "all") => void; toggleResolved: (id: string) => void }) {
  const risks = result.findings.filter((f) => !["pass", "info"].includes(f.severity)).length;
  const scoreTone = result.score >= 80 ? "text-emerald-300" : result.score >= 60 ? "text-amber-300" : "text-red-300";
  const ringTone = result.score >= 80 ? "#34d399" : result.score >= 60 ? "#fbbf24" : "#f87171";
  return <Tabs defaultValue="overview" className="gap-5"><TabsList variant="line" className="w-full justify-start overflow-x-auto border-b border-white/8 pb-0"><TabsTrigger value="overview" className="px-4 pb-3 data-[state=active]:text-emerald-300">Overview</TabsTrigger><TabsTrigger value="findings" className="px-4 pb-3 data-[state=active]:text-emerald-300">Findings <span className="rounded-full bg-white/8 px-1.5 text-[10px]">{risks}</span></TabsTrigger><TabsTrigger value="history" className="px-4 pb-3 data-[state=active]:text-emerald-300">Scan history</TabsTrigger><TabsTrigger value="scope" className="px-4 pb-3 data-[state=active]:text-emerald-300">Scope</TabsTrigger></TabsList>
    <TabsContent value="overview" className="space-y-5"><div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4"><Metric label="Security score" value={`${result.score}/100`} sub={`Grade ${result.grade}`} icon={ShieldCheck} tone={scoreTone} /><Metric label="High risk" value={`${countSeverity(result.findings, "high")}`} sub="Needs attention first" icon={TriangleAlert} tone="text-red-300" /><Metric label="Checks completed" value={`${result.checksRun}`} sub={`${result.durationMs} ms scan time`} icon={Radar} tone="text-sky-300" /><Metric label="Last scanned" value={formatDate(result.scannedAt).split(",")[0]} sub={new URL(result.finalUrl).hostname} icon={Clock3} tone="text-zinc-300" /></div>
      <div className="grid gap-5 xl:grid-cols-[.82fr_1.18fr]"><section className="rounded-2xl border border-white/8 bg-[#0d110f] p-6"><div className="flex items-start justify-between"><div><p className="text-sm font-medium text-white">Security posture</p><p className="mt-1 text-xs text-zinc-500">Current passive-scan result</p></div><Badge className={`${result.score >= 80 ? "bg-emerald-400/10 text-emerald-300" : result.score >= 60 ? "bg-amber-400/10 text-amber-200" : "bg-red-400/10 text-red-300"} border-0`}>Grade {result.grade}</Badge></div><div className="my-7 flex items-center justify-center"><div className="relative grid size-40 place-items-center rounded-full" style={{ background: `conic-gradient(${ringTone} ${result.score * 3.6}deg, #202522 0deg)` }}><div className="grid size-[128px] place-items-center rounded-full bg-[#0d110f]"><div className="text-center"><p className={`text-4xl font-semibold ${scoreTone}`}>{result.score}</p><p className="text-[10px] uppercase tracking-[.18em] text-zinc-600">out of 100</p></div></div></div></div><div className="grid grid-cols-3 gap-2 text-center"><SeverityCount label="High" value={countSeverity(result.findings, "high")} className="text-red-300" /><SeverityCount label="Medium" value={countSeverity(result.findings, "medium")} className="text-amber-200" /><SeverityCount label="Passed" value={countSeverity(result.findings, "pass")} className="text-emerald-300" /></div></section>
        <section className="rounded-2xl border border-white/8 bg-[#0d110f] p-5 sm:p-6"><div className="mb-5 flex items-center justify-between"><div><p className="text-sm font-medium text-white">Priority findings</p><p className="mt-1 text-xs text-zinc-500">Fix these items first</p></div><Badge variant="outline" className="border-white/10 text-zinc-400">{risks} open</Badge></div><div className="space-y-2">{result.findings.filter((f) => ["high", "medium", "low"].includes(f.severity)).sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]).slice(0, 5).map((f) => <FindingRow key={f.id} finding={f} compact resolved={(project.resolvedIds ?? []).includes(f.id)} onToggle={toggleResolved} />)}{risks === 0 && <div className="grid min-h-48 place-items-center text-center"><div><CheckCircle2 className="mx-auto size-9 text-emerald-300" /><p className="mt-3 text-sm text-zinc-300">No priority weaknesses found</p><p className="mt-1 text-xs text-zinc-600">This does not replace deeper staging tests.</p></div></div>}</div></section></div>
      <section className="rounded-2xl border border-white/8 bg-[#0d110f] p-5 sm:p-6"><div className="grid gap-4 md:grid-cols-3"><StatusStrip icon={Globe2} label="Target response" value={`HTTP ${result.statusCode}`} detail={result.finalUrl} /><StatusStrip icon={Gauge} label="Response size" value={`${Math.max(1, Math.round(result.responseSize / 1024))} KB`} detail="HTML inspected safely" /><StatusStrip icon={LockKeyhole} label="Scan mode" value="Production safe" detail="No data changed" /></div></section>
    </TabsContent>
    <TabsContent value="findings" className="space-y-4"><div className="flex flex-wrap gap-2">{(["all", "high", "medium", "low", "info", "pass"] as const).map((v) => <Button key={v} size="sm" variant="outline" onClick={() => setFilter(v)} className={filter === v ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300" : "border-white/8 bg-transparent text-zinc-500"}>{v === "all" ? "All checks" : v}</Button>)}</div><div className="space-y-3">{findings.map((f) => <FindingRow key={f.id} finding={f} resolved={(project.resolvedIds ?? []).includes(f.id)} onToggle={toggleResolved} />)}</div></TabsContent>
    <TabsContent value="history"><section className="overflow-hidden rounded-2xl border border-white/8 bg-[#0d110f]"><div className="border-b border-white/8 p-5"><p className="text-sm font-medium text-white">Recent scans</p><p className="mt-1 text-xs text-zinc-500">Up to 10 reports are stored on this device.</p></div><div className="divide-y divide-white/7">{project.history.map((scan, index) => <div key={`${scan.scannedAt}-${index}`} className="grid gap-3 p-4 sm:grid-cols-[1fr_auto_auto] sm:items-center"><div><p className="text-sm text-zinc-200">Passive website scan</p><p className="mt-1 text-xs text-zinc-600">{formatDate(scan.scannedAt)} · {scan.checksRun} checks</p></div><Badge variant="outline" className="border-white/10 text-zinc-400">{scan.findings.filter((f) => ["high", "medium", "low"].includes(f.severity)).length} findings</Badge><span className={`font-mono text-lg font-semibold ${scan.score >= 80 ? "text-emerald-300" : scan.score >= 60 ? "text-amber-300" : "text-red-300"}`}>{scan.score}</span></div>)}</div></section></TabsContent>
    <TabsContent value="scope"><section className="rounded-2xl border border-white/8 bg-[#0d110f] p-5 sm:p-6"><div className="flex items-center gap-3"><div className="grid size-10 place-items-center rounded-xl bg-emerald-400/10"><ShieldCheck className="size-5 text-emerald-300" /></div><div><p className="text-sm font-medium text-white">Authorized target</p><p className="text-xs text-zinc-500">All bounded test sections available</p></div></div><dl className="mt-6 grid gap-4 sm:grid-cols-2"><ScopeItem label="Project" value={project.name} /><ScopeItem label="Environment label" value={project.environment} /><ScopeItem label="Allowed host" value={new URL(project.url).hostname} /><ScopeItem label="Available modes" value="Passive, active and load" /></dl><div className="mt-6 rounded-xl border border-emerald-400/15 bg-emerald-400/[0.04] p-4"><div className="flex gap-3"><ShieldCheck className="mt-0.5 size-4 shrink-0 text-emerald-300" /><p className="text-xs leading-5 text-zinc-400">The environment label does not lock features. Active checks remain non-destructive and load testing remains capped.</p></div></div></section></TabsContent>
  </Tabs>;
}

function ActiveTests({ project, updateProject }: { project: Project; updateProject: (updates: Partial<Project>) => void }) {
  const [busy, setBusy] = useState(false);
  async function runActive() {
    setBusy(true);
    try {
      const response = await fetch("/api/active", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: project.url }) });
      const data = await response.json() as ActiveResult & { error?: string };
      if (!response.ok) throw new Error(data.error || "Active testing could not finish.");
      updateProject({ activeResult: data }); toast.success(`Active test finished — ${data.findings.length} checks recorded.`);
    } catch (error) { toast.error(error instanceof Error ? error.message : "Active testing failed."); }
    finally { setBusy(false); }
  }
  return <div className="space-y-5">
    <section className="rounded-2xl border border-emerald-400/15 bg-emerald-400/[0.035] p-4"><div className="flex gap-3"><ShieldCheck className="mt-0.5 size-5 shrink-0 text-emerald-300" /><div><p className="text-sm font-medium text-zinc-200">Authorized project</p><p className="mt-1 text-xs leading-5 text-zinc-500">You confirmed ownership when adding this website. All bounded test sections are available regardless of the environment label.</p></div></div></section>
    <section className="rounded-2xl border border-white/8 bg-[#0d110f] p-5 sm:p-6"><div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between"><div><div className="flex items-center gap-2"><SearchCode className="size-5 text-emerald-300" /><h2 className="font-medium text-white">Active test pack</h2></div><p className="mt-2 max-w-2xl text-xs leading-5 text-zinc-500">Discovers public endpoints, checks common accidental exposures, tests allowed methods, harmless error handling and dynamic CORS behavior. No data is altered.</p></div><Button onClick={runActive} disabled={busy} className="bg-emerald-400 text-black hover:bg-emerald-300">{busy ? <Loader2 className="size-4 animate-spin" /> : <Zap className="size-4" />} Run active tests</Button></div></section>
    {project.activeResult && <div className="grid gap-5 xl:grid-cols-[.72fr_1.28fr]"><section className="rounded-2xl border border-white/8 bg-[#0d110f] p-5"><p className="text-xs uppercase tracking-[.15em] text-zinc-600">Last active run</p><div className="mt-5 grid grid-cols-2 gap-3"><SeverityCount label="Requests" value={project.activeResult.requestsMade} className="text-sky-300" /><SeverityCount label="Endpoints" value={project.activeResult.endpoints.length} className="text-emerald-300" /></div><p className="mt-4 text-xs text-zinc-600">{formatDate(project.activeResult.scannedAt)} · {project.activeResult.durationMs} ms</p><div className="mt-5 max-h-52 space-y-1 overflow-y-auto">{project.activeResult.endpoints.map((endpoint) => <p key={endpoint} className="truncate rounded-lg bg-black/20 px-3 py-2 font-mono text-[10px] text-zinc-500">{endpoint}</p>)}</div></section><section className="space-y-3">{project.activeResult.findings.map((finding) => <FindingRow key={finding.id} finding={finding} />)}</section></div>}
  </div>;
}

function LoadTests({ project, updateProject }: { project: Project; updateProject: (updates: Partial<Project>) => void }) {
  const [busy, setBusy] = useState(false);
  const [requestCount, setRequestCount] = useState(20);
  async function runLoad() {
    setBusy(true);
    try {
      const response = await fetch("/api/load-test", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: project.url, requests: requestCount, concurrency: 3 }) });
      const data = await response.json() as LoadResult & { error?: string };
      if (!response.ok) throw new Error(data.error || "Load test could not finish.");
      updateProject({ loadResult: data }); toast.success("Controlled load test complete.");
    } catch (error) { toast.error(error instanceof Error ? error.message : "Load test failed."); }
    finally { setBusy(false); }
  }
  return <div className="space-y-5"><section className="rounded-2xl border border-white/8 bg-[#0d110f] p-5 sm:p-6"><div className="flex items-start gap-3"><span className="grid size-10 shrink-0 place-items-center rounded-xl bg-amber-400/10"><Activity className="size-5 text-amber-300" /></span><div><h2 className="font-medium text-white">Bounded resilience test</h2><p className="mt-1 max-w-2xl text-xs leading-5 text-zinc-500">Sends a small burst of read-only requests and measures speed, errors and status codes. This section is open for every saved website.</p></div></div><div className="mt-6 grid gap-4 md:grid-cols-[1fr_auto]"><div><div className="mb-2 flex justify-between text-xs text-zinc-500"><span>Request count</span><span className="font-mono text-amber-300">{requestCount}</span></div><Slider aria-label="Request count" min={10} max={50} step={10} value={[requestCount]} onValueChange={(values) => setRequestCount(values[0] ?? 20)} className="[&_[data-slot=slider-range]]:bg-emerald-400 [&_[data-slot=slider-track]]:bg-white/10" /></div><Button onClick={runLoad} disabled={busy} className="bg-amber-300 text-black hover:bg-amber-200">{busy ? <Loader2 className="size-4 animate-spin" /> : <Gauge className="size-4" />} Start load test</Button></div></section>
    {project.loadResult && <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4"><Metric label="Successful" value={`${project.loadResult.successful}/${project.loadResult.total}`} sub={`${project.loadResult.failed} failed`} icon={CheckCircle2} tone="text-emerald-300" /><Metric label="Median speed" value={`${project.loadResult.p50Ms} ms`} sub="50th percentile" icon={Gauge} tone="text-sky-300" /><Metric label="Slow edge" value={`${project.loadResult.p95Ms} ms`} sub="95th percentile" icon={Clock3} tone="text-amber-300" /><Metric label="Throughput" value={`${project.loadResult.requestsPerSecond}/s`} sub={formatDate(project.loadResult.testedAt)} icon={Activity} tone="text-violet-300" /></div>}
  </div>;
}

function ProjectSettings({ open, setOpen, project, updateProject, deleteProject }: { open: boolean; setOpen: (open: boolean) => void; project: Project; updateProject: (updates: Partial<Project>) => void; deleteProject: () => void }) {
  const [name, setName] = useState(project.name); const [url, setUrl] = useState(project.url); const [environment, setEnvironment] = useState(project.environment);
  function save() {
    const normalized = normalizeUrl(url); try { new URL(normalized); } catch { return toast.error("Enter a valid website address."); }
    updateProject({ name: name.trim() || project.name, url: normalized, environment }); setOpen(false); toast.success("Project settings saved.");
  }
  return <Dialog open={open} onOpenChange={setOpen}><DialogContent className="border-white/10 bg-[#111513] text-zinc-100 sm:max-w-lg"><DialogHeader><DialogTitle>Project settings</DialogTitle><DialogDescription className="text-zinc-500">Edit the target and label the environment. Every test section remains available.</DialogDescription></DialogHeader><div className="space-y-4 py-2"><div className="space-y-2"><Label htmlFor="edit-name">Project name</Label><Input id="edit-name" value={name} onChange={(e) => setName(e.target.value)} className="border-white/10 bg-black/20" /></div><div className="space-y-2"><Label htmlFor="edit-url">Website address</Label><Input id="edit-url" value={url} onChange={(e) => setUrl(e.target.value)} className="border-white/10 bg-black/20" /></div><div className="space-y-2"><Label>Environment label</Label><div className="grid grid-cols-3 gap-2">{(["production", "staging", "local"] as const).map((value) => <Button key={value} type="button" variant="outline" onClick={() => setEnvironment(value)} className={environment === value ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300" : "border-white/8 bg-transparent text-zinc-500"}>{value}</Button>)}</div><p className="text-[11px] leading-5 text-zinc-600">This label does not lock any feature. Hosted AttackLens still cannot reach localhost or private IP addresses.</p></div></div><DialogFooter className="items-center sm:justify-between"><AlertDialog><AlertDialogTrigger asChild><Button variant="ghost" className="text-red-300 hover:bg-red-400/10 hover:text-red-200"><Trash2 className="size-4" /> Delete</Button></AlertDialogTrigger><AlertDialogContent className="border-white/10 bg-[#111513] text-zinc-100"><AlertDialogHeader><AlertDialogTitle>Delete {project.name}?</AlertDialogTitle><AlertDialogDescription className="text-zinc-500">Its scan history and saved findings will be removed from this device.</AlertDialogDescription></AlertDialogHeader><AlertDialogFooter><AlertDialogCancel>Cancel</AlertDialogCancel><AlertDialogAction onClick={deleteProject} className="bg-red-500 text-white hover:bg-red-400">Delete project</AlertDialogAction></AlertDialogFooter></AlertDialogContent></AlertDialog><div className="flex gap-2"><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button onClick={save} className="bg-emerald-400 text-black hover:bg-emerald-300"><Pencil className="size-4" /> Save changes</Button></div></DialogFooter></DialogContent></Dialog>;
}

function Metric({ label, value, sub, icon: Icon, tone }: { label: string; value: string; sub: string; icon: typeof ShieldCheck; tone: string }) { return <div className="rounded-2xl border border-white/8 bg-[#0d110f] p-5"><div className="flex items-center justify-between"><p className="text-xs text-zinc-500">{label}</p><Icon className={`size-4 ${tone}`} /></div><p className={`mt-3 text-2xl font-semibold ${tone}`}>{value}</p><p className="mt-1 text-[11px] text-zinc-600">{sub}</p></div>; }
function SeverityCount({ label, value, className }: { label: string; value: number; className: string }) { return <div className="rounded-xl bg-white/[0.025] px-2 py-3"><p className={`font-mono text-lg font-semibold ${className}`}>{value}</p><p className="text-[10px] uppercase tracking-[.14em] text-zinc-600">{label}</p></div>; }
function StatusStrip({ icon: Icon, label, value, detail }: { icon: typeof Globe2; label: string; value: string; detail: string }) { return <div className="flex min-w-0 items-center gap-3 rounded-xl border border-white/7 bg-black/10 p-3.5"><span className="grid size-9 shrink-0 place-items-center rounded-lg bg-white/[0.04]"><Icon className="size-4 text-emerald-300" /></span><div className="min-w-0"><p className="text-[10px] uppercase tracking-[.12em] text-zinc-600">{label}</p><p className="mt-0.5 text-sm text-zinc-200">{value}</p><p className="truncate text-[10px] text-zinc-600">{detail}</p></div></div>; }
function ScopeItem({ label, value }: { label: string; value: string }) { return <div className="rounded-xl border border-white/7 bg-white/[0.02] p-4"><dt className="text-[10px] uppercase tracking-[.14em] text-zinc-600">{label}</dt><dd className="mt-1 break-all text-sm text-zinc-300">{value}</dd></div>; }
function FindingRow({ finding, compact = false, resolved = false, onToggle }: { finding: Finding; compact?: boolean; resolved?: boolean; onToggle?: (id: string) => void }) {
  const Icon = finding.severity === "pass" ? CheckCircle2 : finding.severity === "info" ? CircleDot : AlertTriangle;
  return <details className={`group rounded-xl border bg-white/[0.018] open:bg-white/[0.03] ${resolved ? "border-emerald-400/20 opacity-65" : "border-white/7"}`}><summary className={`flex cursor-pointer list-none items-center gap-3 ${compact ? "p-3" : "p-4"}`}><span className={`grid size-8 shrink-0 place-items-center rounded-lg border ${resolved ? severityStyle.pass : severityStyle[finding.severity]}`}>{resolved ? <CheckCircle2 className="size-4" /> : <Icon className="size-4" />}</span><span className="min-w-0 flex-1"><span className={`block truncate text-sm text-zinc-200 ${resolved ? "line-through" : ""}`}>{finding.title}</span><span className="mt-0.5 block text-[10px] text-zinc-600">{finding.category}</span></span><Badge variant="outline" className={`${resolved ? severityStyle.pass : severityStyle[finding.severity]} text-[9px] uppercase`}>{resolved ? "fixed" : finding.severity}</Badge><ChevronRight className="size-4 text-zinc-700 transition group-open:rotate-90" /></summary><div className="border-t border-white/7 px-4 py-4 text-xs leading-5 text-zinc-400"><p>{finding.summary}</p><div className="mt-3 grid gap-3 md:grid-cols-2"><div className="rounded-lg bg-black/20 p-3"><p className="mb-1 text-[9px] font-semibold uppercase tracking-[.16em] text-zinc-600">Evidence</p><code className="break-all font-mono text-[11px] text-zinc-400">{finding.evidence}</code></div><div className="rounded-lg bg-emerald-400/[0.035] p-3"><p className="mb-1 text-[9px] font-semibold uppercase tracking-[.16em] text-emerald-400/60">Recommended fix</p><p className="text-[11px] text-zinc-400">{finding.fix}</p></div></div>{onToggle && finding.severity !== "pass" && <Button size="sm" variant="outline" onClick={(event) => { event.preventDefault(); onToggle(finding.id); }} className="mt-3 border-white/10 bg-transparent text-zinc-300">{resolved ? "Mark as open" : "Mark as fixed"}</Button>}</div></details>;
}
