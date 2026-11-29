// Doble del módulo para pruebas: registra llamadas y permite emitir eventos.
import { vi } from "vitest";
import type { ReviewEvent } from "./api";

export function fakeReview() {
  const evs = new Set<(e: ReviewEvent) => void>();
  return {
    reviewStart: vi.fn(async (_path: string, _platform: string) => "r1"),
    reviewCancel: vi.fn(async (_id: string) => {}),
    onReview: (cb: (e: ReviewEvent) => void) => (evs.add(cb), () => evs.delete(cb)),
    emitReview: (e: ReviewEvent) => evs.forEach((cb) => cb(e)),
  };
}
