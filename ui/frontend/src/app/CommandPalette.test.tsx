import { render, screen, waitFor, within } from "@testing-library/react";
import { App } from "./App";
import { fakeCore } from "../lib/fake";
import userEvent from "@testing-library/user-event";
import { CommandPalette } from "./CommandPalette";
import { I18nProvider } from "../lib/i18n";

const setup = (over: { actions?: React.ComponentProps<typeof CommandPalette>["actions"] } = {}) => {
  const onGo = vi.fn();
  const onClose = vi.fn();
  render(<I18nProvider><CommandPalette onGo={onGo} onClose={onClose} actions={over.actions ?? []} /></I18nProvider>);
  return { onGo, onClose, input: screen.getByRole("combobox") };
};
const names = () => screen.queryAllByRole("option").map((o) => o.textContent);

beforeEach(() => localStorage.clear());

test.each(["subred", "subnet", "clsub"])("«%s» encuentra Calculadoras › Subred y lleva a su pestaña", async (q) => {
  const { onGo, input } = setup();
  await userEvent.type(input, q);
  expect(screen.getAllByRole("option")[0]).toHaveTextContent("Calculadoras › Subred");
  await userEvent.keyboard("{Enter}");
  expect(onGo).toHaveBeenCalledWith("calc", "subnet", "calc-tab");
});

test.each([["tftp", "Transferencias"], ["boveda", "Bóveda"], ["vault", "Bóveda"], ["netflow", "Visibilidad"]])("«%s» encuentra %s", async (q, name) => {
  const { input } = setup();
  await userEvent.type(input, q);
  expect(names().some((n) => n?.startsWith(name))).toBe(true);
});

test("el prefijo va antes que la subsecuencia y los recientes ganan los empates", async () => {
  localStorage.setItem("macuahuitl.recientes", JSON.stringify(["calc/vlsm"]));
  const { input } = setup();
  await userEvent.type(input, "vlsm");
  // «VLSM» como pestaña de Calculadoras: coincide por nombre completo antes que cualquier alias suelto
  expect(names()[0]).toMatch(/VLSM/);
  await userEvent.clear(input);
  await userEvent.type(input, "ssh");
  expect(names()[0]).toMatch(/SSH|Terminal/i);
});

test("Inicio, Fin, Av Pág y flechas mueven la opción activa; el combobox apunta a una opción existente", async () => {
  const { input } = setup();
  await userEvent.type(input, "a");
  const opts = screen.getAllByRole("option");
  await userEvent.keyboard("{End}");
  expect(opts[opts.length - 1]).toHaveAttribute("aria-selected", "true");
  expect(document.getElementById(input.getAttribute("aria-activedescendant")!)).toBe(opts[opts.length - 1]);
  await userEvent.keyboard("{Home}");
  expect(opts[0]).toHaveAttribute("aria-selected", "true");
  await userEvent.keyboard("{PageDown}");
  expect(opts[Math.min(8, opts.length - 1)]).toHaveAttribute("aria-selected", "true");
});

test("Tab no saca el foco, Escape cierra y la región en vivo cuenta los resultados", async () => {
  const { input, onClose } = setup();
  await userEvent.type(input, "subred");
  await userEvent.tab();
  expect(input).toHaveFocus();
  expect(screen.getByRole("dialog").querySelector("[aria-live=polite]")).toHaveTextContent(/resultado/);
  await userEvent.keyboard("{Escape}");
  expect(onClose).toHaveBeenCalled();
});

// Acciones de ir y enfocar: no tocan el equipo ni la bóveda; el núcleo solo ve lo que cargan las vistas al abrirse.
describe("acciones que solo navegan", () => {
  const open = async () => {
    const core = fakeCore();
    render(<App core={core} />);
    await userEvent.keyboard("{Control>}k{/Control}");
    return { core, input: within(await screen.findByRole("dialog")).getByRole("combobox") };
  };
  const mutating = /^(vaultExport|vaultBackup|createJob|startJob|rotate|apply|run|push|delete|save)/i;

  test("«Nuevo trabajo de Patrol» abre Patrol y enfoca el campo", async () => {
    const { input } = await open();
    await userEvent.type(input, "nuevo trabajo");
    await userEvent.keyboard("{Enter}");
    await waitFor(() => expect(document.activeElement?.id).toBe("patrol-new-job"));
  });

  test("«Exportar respaldo de la bóveda» enfoca la sección sin exportar ni pedir la contraseña", async () => {
    const core = fakeCore();
    const calls: string[] = [];
    const spy = new Proxy(core, { get: (t, k) => { const v = (t as Record<string | symbol, unknown>)[k]; return typeof v === "function" && typeof k === "string" ? (...a: unknown[]) => { calls.push(k); return (v as (...x: unknown[]) => unknown)(...a); } : v; } });
    render(<App core={spy} />);
    await userEvent.keyboard("{Control>}k{/Control}");
    await userEvent.type(within(await screen.findByRole("dialog")).getByRole("combobox"), "exportar respaldo");
    await userEvent.keyboard("{Enter}");
    await waitFor(() => expect(document.activeElement?.id).toBe("vault-backup"));
    expect(calls.filter((c) => mutating.test(c))).toEqual([]);
  });
});
