import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ReviewView } from "./ReviewView";
import { fakeCore } from "../../lib/fake";
import { CoreContext, NavContext } from "../../app/activity";
import type { ReviewFile, ReviewFinding } from "./api";
import { modules } from "../index";
import { aliases } from "../aliases";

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
    file("limpio2.txt"),
    file("salto-regla.zip", { skipped: "límite", skippedCode: "review.skip.zip_limit", findings: [rule(3)] }),
    file("heur0.txt", { findings: [heur(0, { length: 9 })] }));
  expect(names()).toEqual(["regla1.txt", "regla2.txt", "salto-regla.zip", "heur1.txt", "heur2.txt", "heur0.txt", "salto.bin"]);
  await userEvent.click(screen.getByRole("button", { name: "Mostrar los 2 limpios" }));
  expect(names()).toEqual(["regla1.txt", "regla2.txt", "salto-regla.zip", "heur1.txt", "heur2.txt", "heur0.txt", "salto.bin", "limpio1.txt", "limpio2.txt"]);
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
  expect(screen.getByText("y 37 más para revisar · cadena de alta entropía")).toBeInTheDocument();
  expect(screen.getByText("y 4 más a la vista")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Copiar ubicación show_run.txt:7:5" }));
  expect(copyText).toHaveBeenCalledWith("show_run.txt:7:5");
});

test("el resumen avisa en peligro, en aviso o en éxito", async () => {
  const core = await start(setup());
  await emit(core, { kind: "summary", runId: "r1", files: 3, skipped: 1, lines: 300, masked: { "enable-secret": 2 }, findingsRule: 2, findingsHeuristic: 5 }, { kind: "done", runId: "r1" });
  expect(screen.getByRole("alert")).toHaveTextContent("2 a la vista: la regla de hoy lo taparía");
  expect(screen.getByText("enable-secret 2")).toBeInTheDocument();
  expect(screen.getByText("3 archivos")).toBeInTheDocument();
});

test("solo heurísticos: aviso", async () => {
  const core = await start(setup());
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
  expect(aliases.review).toContain("tac");
});

const emptyDone = { kind: "done" as const, runId: "r1" };

test("cancelada o con error y sin hallazgos nunca da el aviso verde, solo uno informativo", async () => {
  let core = await start(setup());
  await emit(core, file("limpio.txt"));
  await userEvent.click(screen.getByRole("button", { name: "Cancelar" }));
  await emit(core, emptyDone);
  expect(screen.getByText("En lo revisado hasta ahí: nada a la vista")).toBeInTheDocument();
  expect(screen.queryByText("Nada a la vista")).toBeNull();
});

test("con error y sin hallazgos tampoco hay aviso verde", async () => {
  const core = await start(setup());
  await emit(core, file("limpio.txt"), { ...emptyDone, error: "se cortó" });
  expect(screen.getByText("En lo revisado hasta ahí: nada a la vista")).toBeInTheDocument();
  expect(screen.queryByText("Nada a la vista")).toBeNull();
});

test("un error de uso que llega por review:done se trata como error de inicio", async () => {
  const core = await start(setup());
  await emit(core, file("a.txt", { findings: [rule(1)] }), { ...emptyDone, error: "no existe", errorInfo: { code: "InvalidArgument", reason: "review.err.not_found", metadata: {} } });
  expect(screen.getByRole("alert")).toHaveTextContent("La ruta no existe.");
  expect(screen.queryByText(/Revisión incompleta/)).toBeNull();
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByText(/Resumen/)).toBeNull();
});

test("una ruta de Patrol con una revisión en curso no arranca otra ni cambia el campo, y avisa", async () => {
  const core = fakeCore();
  const go = vi.fn();
  const view = (inbox: Record<string, { data: string; n: number }>) => (
    <CoreContext.Provider value={core}><NavContext.Provider value={{ go, inbox }}><ReviewView core={core} /></NavContext.Provider></CoreContext.Provider>
  );
  const { rerender } = render(view({ "review-path": { data: "/ev/uno", n: 1 } }));
  await act(async () => {});
  expect(core.reviewStart).toHaveBeenCalledWith("/ev/uno", "");
  rerender(view({ "review-path": { data: "/ev/dos", n: 2 } }));
  await act(async () => {});
  expect(core.reviewStart).toHaveBeenCalledTimes(1);
  expect(screen.getByLabelText("Ruta a revisar")).toHaveValue("/ev/uno");
  expect(screen.getByText("Hay otra revisión en curso; cancélala para revisar /ev/dos.")).toBeInTheDocument();
  await emit(core, { kind: "summary", runId: "r1", files: 0, skipped: 0, lines: 0, masked: {}, findingsRule: 0, findingsHeuristic: 0 }, emptyDone);
  expect(screen.getByText("Resumen · /ev/uno")).toBeInTheDocument();
});

test("cancelar antes de que reviewStart responda cancela al conocer el id y queda como cancelada", async () => {
  let resolve!: (id: string) => void;
  const core = setup({ reviewStart: vi.fn(() => new Promise<string>((r) => { resolve = r; })) });
  await start(core);
  await userEvent.click(screen.getByRole("button", { name: "Cancelar" }));
  expect(core.reviewCancel).not.toHaveBeenCalled();
  await act(async () => { resolve("r1"); });
  expect(core.reviewCancel).toHaveBeenCalledWith("r1");
  await emit(core, emptyDone);
  expect(screen.getByText(/Revisión cancelada/)).toBeInTheDocument();
});

test("los eventos que llegan antes de que reviewStart responda se reproducen y los de otro runId se descartan", async () => {
  let resolve!: (id: string) => void;
  const core = setup({ reviewStart: vi.fn(() => new Promise<string>((r) => { resolve = r; })) });
  await start(core);
  await act(async () => { core.emitReview(file("temprano.txt", { findings: [rule(1)] })); core.emitReview(file("ajeno.txt", { runId: "otra", findings: [rule(1)] })); });
  await act(async () => { resolve("r1"); });
  await frames();
  expect(names()).toEqual(["temprano.txt"]);
});

test("el marcador «other» se muestra como marcadores no reconocidos", async () => {
  const core = await start(setup());
  await emit(core, { kind: "summary", runId: "r1", files: 1, skipped: 0, lines: 5, masked: { other: 3 }, findingsRule: 0, findingsHeuristic: 0 }, emptyDone);
  expect(screen.getByText("marcadores no reconocidos 3")).toBeInTheDocument();
});

test("al desmontar con una revisión viva se cancela", async () => {
  const core = setup();
  await start(core);
  cleanup();
  expect(core.reviewCancel).toHaveBeenCalledWith("r1");
});

const sumOf = (o = {}) => ({ kind: "summary" as const, runId: "r1", files: 2, skipped: 0, lines: 5, masked: {}, findingsRule: 0, findingsHeuristic: 0, ...o });

test("con archivos saltados y sin hallazgos no hay aviso verde: avisa cuántos no se revisaron", async () => {
  const core = await start(setup());
  await emit(core, sumOf({ skipped: 2 }), emptyDone);
  expect(screen.queryByText("Nada a la vista")).toBeNull();
  expect(screen.getByText("Nada a la vista en lo revisado; 2 archivos no se revisaron (ver Estado)")).toBeInTheDocument();
});

test("con saltados y heurísticos salen los dos avisos", async () => {
  const core = await start(setup());
  await emit(core, sumOf({ skipped: 1, findingsHeuristic: 3 }), emptyDone);
  expect(screen.getByText("3 para revisar (no son fugas seguras)")).toBeInTheDocument();
  expect(screen.getByText(/1 archivos no se revisaron/)).toBeInTheDocument();
});

test("cancelada con un archivo saltado aplica la misma regla de saltados", async () => {
  const core = await start(setup());
  await emit(core, file("b.bin", { skipped: "binario", skippedCode: "review.skip.binary" }));
  await userEvent.click(screen.getByRole("button", { name: "Cancelar" }));
  await emit(core, emptyDone);
  expect(screen.getByText(/1 archivos no se revisaron/)).toBeInTheDocument();
  expect(screen.queryByText("Nada a la vista")).toBeNull();
});

test("un summary sin archivos es informativo, no verde", async () => {
  const core = await start(setup());
  await emit(core, sumOf({ files: 0 }), emptyDone);
  expect(screen.getByText("No había archivos que revisar")).toBeInTheDocument();
  expect(screen.queryByText("Nada a la vista")).toBeNull();
});

test("un cancel rechazado con run_gone después del done no muestra error", async () => {
  const gone = Object.assign(new Error("ya no existe"), { cause: { code: "NotFound", reason: "bridge.err.run_gone", metadata: {} } });
  const core = await start(setup({ reviewCancel: vi.fn(async () => { throw gone; }) }));
  await emit(core, file("a.txt"));
  await userEvent.click(screen.getByRole("button", { name: "Cancelar" }));
  await emit(core, emptyDone);
  expect(screen.queryByText("ya no existe")).toBeNull();
});

test("desmontar antes de conocer el runId cancela al llegar el id", async () => {
  let resolve!: (id: string) => void;
  const core = setup({ reviewStart: vi.fn(() => new Promise<string>((r) => { resolve = r; })) });
  await start(core);
  cleanup();
  expect(core.reviewCancel).not.toHaveBeenCalled();
  await act(async () => { resolve("r1"); });
  expect(core.reviewCancel).toHaveBeenCalledWith("r1");
});

test("al terminar la revisión, la ruta que esperaba pasa al campo sin arrancar sola", async () => {
  const core = fakeCore();
  const view = (inbox: Record<string, { data: string; n: number }>) => (
    <CoreContext.Provider value={core}><NavContext.Provider value={{ go: vi.fn(), inbox }}><ReviewView core={core} /></NavContext.Provider></CoreContext.Provider>
  );
  const { rerender } = render(view({ "review-path": { data: "/ev/uno", n: 1 } }));
  await act(async () => {});
  rerender(view({ "review-path": { data: "/ev/dos", n: 2 } }));
  await act(async () => {});
  await emit(core, sumOf({ files: 1 }), emptyDone);
  expect(screen.queryByText(/Hay otra revisión/)).toBeNull();
  expect(screen.getByLabelText("Ruta a revisar")).toHaveValue("/ev/dos");
  expect(core.reviewStart).toHaveBeenCalledTimes(1);
});

test("un error en el done después del summary se ignora", async () => {
  const core = await start(setup());
  await emit(core, sumOf({ files: 1 }), { ...emptyDone, error: "tarde" });
  expect(screen.queryByText(/Revisión incompleta/)).toBeNull();
  expect(screen.getByText("Nada a la vista")).toBeInTheDocument();
});

test("cancelada antes del primer archivo no dice que no había archivos", async () => {
  const core = await start(setup());
  await userEvent.click(screen.getByRole("button", { name: "Cancelar" }));
  await emit(core, emptyDone);
  expect(screen.queryByText("No había archivos que revisar")).toBeNull();
  expect(screen.getByText("En lo revisado hasta ahí: nada a la vista")).toBeInTheDocument();
});
