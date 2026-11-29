import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ReviewView } from "./ReviewView";
import { fakeCore } from "../../lib/fake";
import { CoreContext, NavContext } from "../../app/activity";
import type { ReviewFile, ReviewFinding } from "./api";
import { modules } from "../index";

const rule = (line: number, o: Partial<ReviewFinding> = {}): ReviewFinding => ({ line, col: 5, length: 12, rule: "enable-secret", ruleText: "enable secret sin tapar", confidence: "rule", ...o });
const heur = (line: number, o: Partial<ReviewFinding> = {}): ReviewFinding => ({ line, col: 3, length: 40, rule: "entropy", ruleText: "cadena de alta entropía", confidence: "heuristic", ...o });
const file = (name: string, o: Partial<ReviewFile> = {}) => ({ kind: "file" as const, runId: "r1", name, masked: {}, findings: [], lines: 10, skipped: "", skippedCode: "", ...o });

const setup = (over = {}) => {
  const core = fakeCore(over);
  const go = vi.fn();
  render(<CoreContext.Provider value={core}><NavContext.Provider value={{ go, inbox: {} }}><ReviewView core={core} /></NavContext.Provider></CoreContext.Provider>);
  return core;
};
// Los eventos se juntan y se vuelcan una vez por cuadro.
const frames = async () => { await act(async () => { await new Promise((r) => requestAnimationFrame(() => r(null))); await new Promise((r) => requestAnimationFrame(() => r(null))); }); };
const emit = async (core: ReturnType<typeof setup>, ...e: Parameters<typeof core.emitReview>[0][]) => { await act(async () => { e.forEach((x) => core.emitReview(x)); }); await frames(); };
const start = async (core: ReturnType<typeof setup>, path = "/ev/caso") => {
  await userEvent.type(screen.getByLabelText("Ruta a revisar"), path);
  await userEvent.click(screen.getByRole("button", { name: /^Revisar/ }));
  await act(async () => {});
  return core;
};
const names = () => within(screen.getByRole("table", { name: "Archivos revisados" })).getAllByRole("row").slice(1).map((r) => r.querySelector("td")?.textContent ?? "");

test("sin ruta, «Revisar» dice qué falta y no arranca", () => {
  const core = setup();
  expect(screen.getByRole("button", { name: /^Revisar/ })).toBeDisabled();
  expect(screen.getByText(/Falta la ruta/)).toBeInTheDocument();
  expect(core.reviewStart).not.toHaveBeenCalled();
});

test("arranca con la ruta y sin plataforma, e ignora los eventos de otra revisión", async () => {
  const core = await start(setup());
  expect(core.reviewStart).toHaveBeenCalledWith("/ev/caso", "");
  await emit(core, file("ajeno.txt", { runId: "otra", findings: [rule(1)] }), file("mio.txt", { findings: [rule(1)] }));
  expect(names()).toEqual(["mio.txt"]);
});

test("un error al iniciar se traduce por su motivo", async () => {
  const err = Object.assign(new Error("rpc error: code = InvalidArgument desc = no existe"), { cause: { code: "InvalidArgument", reason: "review.err.not_found", metadata: {} } });
  const core = setup({ reviewStart: vi.fn(async () => { throw err; }) });
  await start(core);
  expect(await screen.findByRole("alert")).toHaveTextContent("La ruta no existe.");
});

test("orden: regla, heurística, saltados y limpios al final; dentro de cada grupo, por llegada; los limpios se muestran a pedido", async () => {
  const core = await start(setup());
  await emit(core,
    file("limpio1.txt"),
    file("heur1.txt", { findings: [heur(1)] }),
    file("salto.bin", { skipped: "binario", skippedCode: "review.skip.binary" }),
    file("regla1.txt", { findings: [rule(2)] }),
    file("heur2.txt", { findings: [heur(4)] }),
    file("regla2.txt", { findings: [rule(9)] }),
    file("limpio2.txt"));
  expect(names()).toEqual(["regla1.txt", "regla2.txt", "heur1.txt", "heur2.txt", "salto.bin"]);
  await userEvent.click(screen.getByRole("button", { name: "Mostrar los 2 limpios" }));
  expect(names()).toEqual(["regla1.txt", "regla2.txt", "heur1.txt", "heur2.txt", "salto.bin", "limpio1.txt", "limpio2.txt"]);
});

test("al expandir una fila salen sus hallazgos con insignia, «y N más» y copiar ubicación", async () => {
  const copyText = vi.fn(async () => {});
  const core = await start(setup({ copyText }));
  await emit(core, file("show_run.txt", { findings: [rule(7), heur(12, { col: 9, length: 33 }), heur(0, { length: 37 }), rule(0, { rule: "more", length: 4, ruleText: "más hallazgos" })] }));
  await userEvent.click(screen.getByRole("button", { name: "Ver hallazgos de show_run.txt" }));
  expect(screen.getByText("7:5 · 12 caracteres · enable secret sin tapar")).toBeInTheDocument();
  expect(screen.getByText("12:9 · 33 caracteres · cadena de alta entropía")).toBeInTheDocument();
  expect(screen.getAllByText("a la vista").length).toBeGreaterThan(0);
  expect(screen.getAllByText("revisar").length).toBeGreaterThan(0);
  expect(screen.getByText("y 37 más para revisar")).toBeInTheDocument();
  expect(screen.getByText("y 4 más a la vista")).toBeInTheDocument();
  await userEvent.click(screen.getAllByRole("button", { name: "Copiar ubicación" })[0]);
  expect(copyText).toHaveBeenCalledWith("show_run.txt:7:5");
});

test("el resumen avisa en peligro, en aviso o en éxito", async () => {
  let core = await start(setup());
  await emit(core, { kind: "summary", runId: "r1", files: 3, skipped: 1, lines: 300, masked: { "enable-secret": 2 }, findingsRule: 2, findingsHeuristic: 5 }, { kind: "done", runId: "r1" });
  expect(screen.getByRole("alert")).toHaveTextContent("2 a la vista: la regla de hoy lo taparía");
  expect(screen.getByText("enable-secret 2")).toBeInTheDocument();
  expect(screen.getByText("3 archivos")).toBeInTheDocument();
});

test("solo heurísticos: aviso; nada: éxito", async () => {
  let core = await start(setup());
  await emit(core, { kind: "summary", runId: "r1", files: 1, skipped: 0, lines: 5, masked: {}, findingsRule: 0, findingsHeuristic: 5 }, { kind: "done", runId: "r1" });
  expect(screen.getByRole("status")).toHaveTextContent("5 para revisar (no son fugas seguras)");
});

test("sin hallazgos: «Nada a la vista»", async () => {
  const core = await start(setup());
  await emit(core, { kind: "summary", runId: "r1", files: 1, skipped: 0, lines: 5, masked: {}, findingsRule: 0, findingsHeuristic: 0 }, { kind: "done", runId: "r1" });
  expect(screen.getByRole("status")).toHaveTextContent("Nada a la vista");
});

test("review:done con error avisa que quedó incompleta y conserva lo recibido", async () => {
  const core = await start(setup());
  await emit(core, file("a.txt", { findings: [rule(1)] }), { kind: "done", runId: "r1", error: "se cortó" });
  expect(screen.getByText("Revisión incompleta: se cortó")).toBeInTheDocument();
  expect(names()).toEqual(["a.txt"]);
  expect(screen.getByRole("button", { name: /^Revisar/ })).toBeEnabled();
});

test("cancelar llama a reviewCancel; la cancelada conserva lo parcial y suma el resumen de los archivos", async () => {
  const core = await start(setup());
  await emit(core, file("a.txt", { findings: [rule(1), rule(2)] }));
  expect(screen.getByText(/Revisando/)).toHaveTextContent("1");
  await userEvent.click(screen.getByRole("button", { name: "Cancelar" }));
  expect(core.reviewCancel).toHaveBeenCalledWith("r1");
  await emit(core, { kind: "done", runId: "r1" });
  expect(screen.getByText("Revisión cancelada. Se muestra lo revisado hasta ahí.")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("2 a la vista");
  expect(names()).toEqual(["a.txt"]);
});

test("la vista se anuncia en Análisis con su alias", () => {
  expect(modules.find((m) => m.id === "review")).toMatchObject({ label: "nav.review", group: "analysis" });
});
