import { render, screen, waitFor, within } from "@testing-library/react";
import { App } from "./App";
import { fakeCore } from "../lib/fake";
import userEvent from "@testing-library/user-event";
import { CommandPalette } from "./CommandPalette";
import { I18nProvider } from "../lib/i18n";
import { CoreContext } from "./activity";
import { DEVICE_ACTIONS, paletteDeviceActions } from "../components/deviceActions";
import type { Host } from "../modules/inventory/api";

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

test("el prefijo va antes que la subsecuencia", async () => {
  const { input } = setup();
  await userEvent.type(input, "vlsm");
  // «VLSM» como pestaña de Calculadoras: coincide por nombre completo antes que cualquier alias suelto
  expect(names()[0]).toMatch(/VLSM/);
  await userEvent.clear(input);
  await userEvent.type(input, "ssh");
  expect(names()[0]).toMatch(/SSH|Terminal/i);
});

// «ac» empata (por el grupo «Acceso») a SSH, Consola serie y Transferencias; ACL va antes por prefijo.
test("los recientes ganan los empates de puntuación entre módulos", async () => {
  const pos = async () => { const { input } = setup(); await userEvent.type(input, "ac"); const n = names(); return [n.findIndex((x) => x?.startsWith("Consola")), n.findIndex((x) => x?.startsWith("SSH"))]; };
  const [c0, s0] = await pos();
  expect(s0).toBeLessThan(c0); // manifiesto: SSH antes que Consola
  document.body.innerHTML = "";
  localStorage.setItem("macuahuitl.recientes", JSON.stringify(["console"]));
  const [c1, s1] = await pos();
  expect(c1).toBeLessThan(s1);
});

test("sin resultados la región en vivo lo anuncia", async () => {
  const { input } = setup();
  await userEvent.type(input, "zzzzqq");
  expect(screen.getByRole("dialog").querySelector("[aria-live=polite]")).toHaveTextContent("Sin resultados para «zzzzqq»");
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

describe("libreta de equipos y submenú", () => {
  const host = { id: "a1", name: "SW-CORE", address: "10.0.0.1", port: 22, platform: "ios", folder: "", tags: [], credentialId: "c1", credentialLabel: "SECRETO-ETIQUETA", notes: "NOTA-PRIVADA", startCommand: "", protocol: "ssh" } as unknown as Host;
  const mount = (listHosts: (f?: { query?: string }) => Promise<Host[]>) => {
    const core = fakeCore({ listHosts: vi.fn(listHosts) });
    const onGo = vi.fn();
    render(<I18nProvider><CoreContext.Provider value={core}><CommandPalette onGo={onGo} onClose={vi.fn()} actions={[]} /></CoreContext.Provider></I18nProvider>);
    return { core, onGo, input: screen.getByRole("combobox") };
  };

  test("con 1 carácter no consulta; con 2 sí, sin credencial ni notas en el DOM", async () => {
    const { core, input } = mount(async () => [host]);
    await userEvent.type(input, "s");
    await new Promise((r) => setTimeout(r, 250));
    expect(core.listHosts).not.toHaveBeenCalled();
    await userEvent.type(input, "w");
    expect(await screen.findByRole("option", { name: /SW-CORE/ })).toHaveTextContent("10.0.0.1 · ssh");
    expect(core.listHosts).toHaveBeenCalledWith({ query: "sw" });
    expect(document.body.textContent).not.toMatch(/SECRETO-ETIQUETA|NOTA-PRIVADA/);
  });

  test("una respuesta vieja no pisa a la nueva", async () => {
    const slow = new Promise<Host[]>((r) => setTimeout(() => r([{ ...host, name: "VIEJO" }]), 400));
    const { input } = mount((f) => (f?.query === "sw" ? slow : Promise.resolve([{ ...host, name: "NUEVO" }])));
    await userEvent.type(input, "sw");
    await new Promise((r) => setTimeout(r, 200)); // sale la petición lenta
    await userEvent.type(input, "i");
    expect(await screen.findByRole("option", { name: /NUEVO/ })).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 500));
    expect(screen.queryByRole("option", { name: /VIEJO/ })).not.toBeInTheDocument();
  });

  test("un error del núcleo no deja sección ni mensaje", async () => {
    const { core, input } = mount(async () => { throw new Error("cerrada"); });
    await userEvent.type(input, "sw");
    await waitFor(() => expect(core.listHosts).toHaveBeenCalled());
    expect(screen.queryByText("Equipos")).not.toBeInTheDocument();
    expect(screen.queryByText(/cerrada/)).not.toBeInTheDocument();
  });

  test("elegir un equipo abre sus acciones; Abrir terminal entrega terminal-host; Retroceso vuelve", async () => {
    const { core, onGo, input } = mount(async () => [host]);
    await userEvent.type(input, "sw");
    await userEvent.click(await screen.findByRole("option", { name: /SW-CORE/ }));
    expect(screen.getByRole("combobox", { name: "Acciones para SW-CORE" })).toBeInTheDocument();
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(["Abrir terminal", "Consola serie", "Ping", "Traceroute", "Respaldar", "Abrir en Flota", "Copiar IP"]);
    await userEvent.keyboard("{Backspace}");
    expect(screen.getByRole("combobox", { name: /Módulo o acción/ })).toBeInTheDocument();
    await userEvent.type(screen.getByRole("combobox"), "sw");
    await userEvent.click(await screen.findByRole("option", { name: /SW-CORE/ }));
    await userEvent.click(screen.getByRole("option", { name: "Abrir terminal" }));
    expect(onGo).toHaveBeenCalledWith("terminal", "a1", "terminal-host");
    // elegir cualquier acción de navegación no toca el núcleo salvo la lectura de la libreta
    expect(Object.entries(core).filter(([k, v]) => k !== "listHosts" && vi.isMockFunction(v) && (v as ReturnType<typeof vi.fn>).mock.calls.length)).toEqual([]);
  });

  test("Escape en el submenú vuelve; el segundo cierra", async () => {
    const onClose = vi.fn();
    const core = fakeCore({ listHosts: vi.fn(async () => [host]) });
    render(<I18nProvider><CoreContext.Provider value={core}><CommandPalette onGo={vi.fn()} onClose={onClose} actions={[]} /></CoreContext.Provider></I18nProvider>);
    await userEvent.type(screen.getByRole("combobox"), "sw");
    await userEvent.click(await screen.findByRole("option", { name: /SW-CORE/ }));
    await userEvent.type(screen.getByRole("combobox"), "term");
    await userEvent.keyboard("{Escape}");
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole("combobox")).toHaveValue(""); // la búsqueda del equipo no se queda al volver
    await userEvent.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalled();
  });
});

test("la paleta solo ofrece las acciones de equipo con navOnly", () => {
  const list = [...DEVICE_ACTIONS, { id: "reload", label: "device.ping" as const, navOnly: false }];
  expect(paletteDeviceActions(list).map((a) => a.id)).not.toContain("reload");
  expect(paletteDeviceActions().length).toBe(DEVICE_ACTIONS.length);
});
