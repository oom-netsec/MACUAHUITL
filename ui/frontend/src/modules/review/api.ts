import type { ErrInfo } from "../../lib/coreError";
// Contrato del módulo con el puente (ui/bridge/review.go) y su implementación de Wails. El núcleo nunca manda el texto del archivo.
import { Events } from "@wailsio/runtime";

// line 0 = «y N más» de un grupo, con la cuenta en length; rule "more" = pasado del tope por archivo.
export interface ReviewFinding { line: number; col: number; length: number; rule: string; ruleText: string; confidence: "rule" | "heuristic" }
export interface ReviewFile { runId: string; name: string; masked: Record<string, number>; findings: ReviewFinding[]; lines: number; skipped: string; skippedCode: string }
export interface ReviewSummary { runId: string; files: number; skipped: number; lines: number; masked: Record<string, number>; findingsRule: number; findingsHeuristic: number }
export interface ReviewDone { runId: string; error?: string; errorInfo?: ErrInfo }
export type ReviewEvent =
  | ({ kind: "file" } & ReviewFile)
  | ({ kind: "summary" } & ReviewSummary)
  | ({ kind: "done" } & ReviewDone);

export interface ReviewAPI {
  reviewStart(path: string, platform: string): Promise<string>;
  reviewCancel(runId: string): Promise<void>;
  onReview(cb: (e: ReviewEvent) => void): () => void;
}

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

export const reviewWails = (call: Call): ReviewAPI => ({
  reviewStart: (path, platform) => call("ReviewStart", path, platform),
  reviewCancel: (id) => call("ReviewCancel", id),
  onReview: (cb) => {
    const a = Events.On("review:file", (e) => cb({ kind: "file", ...(e.data as ReviewFile) }));
    const b = Events.On("review:summary", (e) => cb({ kind: "summary", ...(e.data as ReviewSummary) }));
    const c = Events.On("review:done", (e) => cb({ kind: "done", ...(e.data as ReviewDone) }));
    return () => { a(); b(); c(); };
  },
});
