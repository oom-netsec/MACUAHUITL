import { act, render, screen, waitFor, within } from "@testing-library/react";
import { NavContext, type Delivery } from "../../app/activity";
import userEvent from "@testing-library/user-event";
import { TerminalView } from "./TerminalView";
import { fakeCore } from "../../lib/fake";
import { FakeTerm } from "./xtermMock";
import { fakeInventory, sampleHosts, telnetHost } from "../inventory/fake";

vi.mock("@xterm/xterm", async () => ({ Terminal: (await import("./xtermMock")).FakeTerm }));
vi.mock("@xterm/addon-fit", async () => ({ FitAddon: (await import("./xtermMock")).FakeFit }));
vi.mock("@xterm/addon-search", async () => ({ SearchAddon: (await import("./xtermMock")).FakeSearch }));
vi.mock("@xterm/addon-webgl", async () => ({ WebglAddon: (await import("./xtermMock")).FakeWebgl }));

const cred = { id: "c".repeat(32), label: "admin lab", username: "admin", kind: "password" as const, hasEnable: false, hasSshKey: false };
beforeEach(() => {
  FakeTerm.all.length = 0;
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(800);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(400);
  vi.stubGlobal("ResizeObserver", class { observe() {} disconnect() {} unobserve() {} });
});
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

test("conectar con un clic manda hostId y no dirección ni credencial", async () => {
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={core} />);
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-CORE" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const req = (core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[0][0];
  expect(req).toEqual({ name: "LAB-CORE", hostId: sampleHosts[0].id, expectedStartupCommand: "", accept: [], rows: expect.any(Number), cols: expect.any(Number) });
  expect(req).not.toHaveProperty("address");
  expect(req).not.toHaveProperty("credentialId");
});

test("un host sin credencial abre en modo tecleado: hostId y nada más, sin pedir nada antes", async () => {
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={core} />);
  const b = await screen.findByRole("button", { name: "Conectar a LAB-AP" });
  expect(b).toBeEnabled();
  await userEvent.click(b);
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const req = (core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[0][0];
  expect(req).toEqual({ name: "LAB-AP", hostId: sampleHosts[1].id, expectedStartupCommand: "", accept: [], rows: expect.any(Number), cols: expect.any(Number) });
});

test("un host sin credencial manda el usuario escrito; uno con credencial nunca lo manda", async () => {
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={core} />);
  await userEvent.selectOptions(await screen.findByLabelText("Credencial"), "Escribir usuario y contraseña al conectar");
  await userEvent.type(screen.getByLabelText("Usuario (opcional)"), " admin ");
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-AP" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const calls = () => (core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls;
  expect(calls()[0][0]).toEqual({ name: "LAB-AP", hostId: sampleHosts[1].id, expectedStartupCommand: "", username: "admin", accept: [], rows: expect.any(Number), cols: expect.any(Number) });
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-CORE" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(2));
  expect(calls()[1][0]).not.toHaveProperty("username");
  expect(calls()[1][0]).not.toHaveProperty("credentialId");
});

test("el reintento con la huella de un host tecleado reenvía hostId y el usuario", async () => {
  const fp = "pNHDf6UtoRxP6cpwKx8lTIgynz79VhQDMyc6PwSU8OU";
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={core} />);
  await userEvent.selectOptions(await screen.findByLabelText("Credencial"), "Escribir usuario y contraseña al conectar");
  await userEvent.type(screen.getByLabelText("Usuario (opcional)"), "admin");
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-AP" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  act(() => { core.emitTerminal({ runId: "t1", done: true, error: "x", errorInfo: { code: "FailedPrecondition", reason: "transport.hostkey.unknown", metadata: { host: "ap1.lab:2222", fingerprint: `SHA256:${fp}`, key_type: "ssh-ed25519" } } }); });
  await userEvent.click(await screen.findByRole("button", { name: "Confiar y reintentar" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(2));
  expect((core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[1][0]).toMatchObject({ hostId: sampleHosts[1].id, username: "admin", acceptedKeys: [{ host: "ap1.lab:2222", fingerprint: `SHA256:${fp}` }] });
});

test("la huella de la primera vez se confirma igual y el reintento sigue usando hostId", async () => {
  const fp = "pNHDf6UtoRxP6cpwKx8lTIgynz79VhQDMyc6PwSU8OU";
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={core} />);
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-CORE" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  act(() => { core.emitTerminal({ runId: "t1", done: true, error: "x", errorInfo: { code: "FailedPrecondition", reason: "transport.hostkey.unknown", metadata: { host: "10.9.0.1:22", fingerprint: `SHA256:${fp}` } } }); });
  expect(await screen.findByText(`SHA256:${fp}`)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Confiar y reintentar" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(2));
  // Exacto (sin «accept» ni huella en el campo): sin dirección, puerto ni credencial.
  expect((core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[1][0]).toEqual({ name: "LAB-CORE", hostId: sampleHosts[0].id, expectedStartupCommand: "", accept: [], acceptedKeys: [{ host: "10.9.0.1:22", fingerprint: `SHA256:${fp}` }], rows: expect.any(Number), cols: expect.any(Number) });
});

test("junto al botón se ve la orden de inicio y viaja como expectedStartupCommand (también al reintentar con la huella)", async () => {
  const fp = "pNHDf6UtoRxP6cpwKx8lTIgynz79VhQDMyc6PwSU8OU";
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]), listHosts: vi.fn(async () => [{ ...sampleHosts[0], startCommand: "tmux attach -t main", platform: "linux" as const }]) });
  render(<TerminalView core={core} />);
  const btn = await screen.findByRole("button", { name: "Conectar a LAB-CORE" });
  expect(btn.closest("li")).toHaveTextContent("tmux attach -t main");
  await userEvent.click(btn);
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const calls = () => (core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls;
  expect(calls()[0][0]).toMatchObject({ hostId: sampleHosts[0].id, expectedStartupCommand: "tmux attach -t main" });
  expect(calls()[0][0]).not.toHaveProperty("address");
  act(() => { core.emitTerminal({ runId: "t1", done: true, error: "x", errorInfo: { code: "FailedPrecondition", reason: "transport.hostkey.unknown", metadata: { host: "10.9.0.1:22", fingerprint: `SHA256:${fp}`, key_type: "ssh-ed25519" } } }); });
  await userEvent.click(await screen.findByRole("button", { name: "Confiar y reintentar" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(2));
  expect(calls()[1][0]).toMatchObject({ expectedStartupCommand: "tmux attach -t main", acceptedKeys: [{ host: "10.9.0.1:22", fingerprint: `SHA256:${fp}` }] }); // la misma orden que se mostró
});

test("si el núcleo no conecta porque la orden cambió, lo dice claro y recarga los hosts guardados", async () => {
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={core} />);
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-CORE" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const lists = (core.listHosts as ReturnType<typeof vi.fn>).mock.calls.length;
  act(() => { core.emitTerminal({ runId: "t1", done: true, error: "terminal: la orden de inicio cambió", errorInfo: { code: "FailedPrecondition", reason: "terminal.err.startup_changed", metadata: {} } }); });
  expect(await screen.findByText(/La orden de inicio cambió desde que la viste/)).toBeVisible();
  await waitFor(() => expect((core.listHosts as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(lists));
});

const keyCred = { id: "k".repeat(32), label: "llave lab", username: "netops", kind: "key" as const, hasEnable: false, hasSshKey: true };

test("la conexión manual no ofrece credenciales de llave ni las deja por omisión", async () => {
  render(<TerminalView core={fakeCore({ listCredentials: vi.fn(async () => [keyCred, cred]) })} />);
  const sel = await screen.findByLabelText("Credencial");
  await waitFor(() => expect(sel).toHaveValue(cred.id));
  expect(screen.queryByRole("option", { name: /llave lab/ })).toBeNull();
});

test("un host con credencial de llave elegido en la libreta se abre por hostId", async () => {
  const hosts = sampleHosts.map((h, i) => (i === 0 ? { ...h, credentialId: keyCred.id } : h));
  const core = fakeCore({ listCredentials: vi.fn(async () => [keyCred, cred]), listHosts: vi.fn(async () => hosts) });
  render(<TerminalView core={core} />);
  await screen.findByRole("button", { name: "Conectar a LAB-CORE" });
  await userEvent.selectOptions(screen.getByLabelText(/Host de la libreta/i), hosts[0].id);
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const req = (core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[0][0];
  expect(req).toMatchObject({ hostId: hosts[0].id });
  expect(req).not.toHaveProperty("credentialId");
});

test("el botón del host anuncia su orden de inicio", async () => {
  const hosts = sampleHosts.map((h, i) => (i === 0 ? { ...h, startCommand: "tmux attach -t main" } : h));
  render(<TerminalView core={fakeCore({ listCredentials: vi.fn(async () => [cred]), listHosts: vi.fn(async () => hosts) })} />);
  expect(await screen.findByRole("button", { name: "Conectar a LAB-CORE" })).toHaveAccessibleDescription(/tmux attach -t main/);
});

test("la huella de la primera vez muestra host:puerto, tipo de llave y la orden ssh-keygen para Linux y Windows", async () => {
  const fp = "pNHDf6UtoRxP6cpwKx8lTIgynz79VhQDMyc6PwSU8OU";
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={core} />);
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-CORE" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  act(() => { core.emitTerminal({ runId: "t1", done: true, error: "x", errorInfo: { code: "FailedPrecondition", reason: "transport.hostkey.unknown", metadata: { host: "10.9.0.1:22", fingerprint: `SHA256:${fp}`, key_type: "ecdsa-sha2-nistp256" } } }); });
  expect(await screen.findByText("10.9.0.1:22")).toBeVisible();
  expect(screen.getByText("ecdsa-sha2-nistp256")).toBeVisible();
  expect(screen.getByText(`SHA256:${fp}`)).toBeVisible();
  expect(screen.getByText("ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub")).toBeVisible();
  expect(screen.getByText("ssh-keygen -lf C:\\ProgramData\\ssh\\ssh_host_ecdsa_key.pub")).toBeInTheDocument(); // en «otro sistema» (plegado)
});

// Defensa: si la apertura misma se rechaza por la llave de host (sin pestaña ni stream), el aviso igual ofrece aceptarla.
// El núcleo de hoy lo manda por el stream (terminal:done, cubierto arriba); esto cubre un puente o núcleo que lo rechace antes.
test.each([
  ["nueva", "unknown", "Confiar y reintentar"],
  ["cambiada", "changed", "Confiar y reintentar"],
])("si la apertura por hostId se rechaza por llave de host %s, se ofrece aceptarla y reintenta con hostId y la huella", async (_n, kind, accept) => {
  const fp = "pNHDf6UtoRxP6cpwKx8lTIgynz79VhQDMyc6PwSU8OU";
  const open = vi.fn().mockRejectedValueOnce(new Error("x", { cause: { code: "FailedPrecondition", reason: `transport.hostkey.${kind === "changed" ? "changed" : "unknown"}`, metadata: { host: "10.9.0.1:22", fingerprint: `SHA256:${fp}` } } })).mockResolvedValue("t2");
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]), terminalOpen: open });
  render(<TerminalView core={core} />);
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-CORE" }));
  expect(await screen.findByText(`SHA256:${fp}`)).toBeInTheDocument();
  if (kind === "changed") expect(screen.getByText(/CAMBIÓ/)).toBeInTheDocument();
  if (kind === "changed") await userEvent.click(screen.getByLabelText(/Entiendo que la llave/));
  await userEvent.click(screen.getByRole("button", { name: accept }));
  await waitFor(() => expect(open).toHaveBeenCalledTimes(2));
  expect(open.mock.calls[1][0]).toEqual({ name: "LAB-CORE", hostId: sampleHosts[0].id, expectedStartupCommand: "", accept: [], acceptedKeys: [{ host: "10.9.0.1:22", fingerprint: `SHA256:${fp}` }], rows: expect.any(Number), cols: expect.any(Number) });
  await waitFor(() => expect(screen.queryByText(`SHA256:${fp}`)).toBeNull()); // el aviso se va al reintentar
});

test("un host guardado sin credencial no manda un usuario cuyo campo ya no se ve", async () => {
  const core = fakeCore({ listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={core} />);
  await userEvent.selectOptions(await screen.findByLabelText("Credencial"), "Escribir usuario y contraseña al conectar");
  await userEvent.type(screen.getByLabelText("Usuario (opcional)"), "admin");
  await userEvent.selectOptions(screen.getByLabelText("Credencial"), cred.id); // el campo se oculta
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-AP" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  expect((core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[0][0]).not.toHaveProperty("username");
});

const telnetCore = (c = [cred]) => fakeCore({ ...fakeInventory([...sampleHosts, telnetHost]), listCredentials: vi.fn(async () => c) });

test("un host telnet abre por hostId sin protocol, username ni huellas, y la pestaña queda como Telnet", async () => {
  const core = telnetCore();
  render(<TerminalView core={core} />);
  await userEvent.selectOptions(await screen.findByLabelText("Credencial"), "Escribir usuario y contraseña al conectar");
  await userEvent.type(screen.getByLabelText("Usuario (opcional)"), "admin"); // el campo visible no debe viajar
  const b = await screen.findByRole("button", { name: "Conectar a OLD-SW" });
  expect(b.closest("li")).toHaveTextContent("Telnet");
  await userEvent.click(b);
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const req = (core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[0][0];
  expect(req).toEqual({ name: "OLD-SW", hostId: telnetHost.id, accept: [], rows: expect.any(Number), cols: expect.any(Number) });
  act(() => { core.emitTerminal({ runId: "t1", opened: "23" }); });
  expect(await screen.findByText(/Telnet · conectado a 23/)).toBeVisible();
  act(() => { core.emitTerminal({ runId: "t1", done: true, error: "x", errorInfo: { code: "FailedPrecondition", reason: "transport.hostkey.unknown", metadata: { host: "10.8.0.9:23", fingerprint: "SHA256:abc", key_type: "ssh-ed25519" } } }); });
  expect(screen.queryByRole("button", { name: "Confiar y reintentar" })).toBeNull(); // Telnet no tiene huellas
});

test("con el formulario en Telnet la lista de hosts sigue y cada host abre con su protocolo", async () => {
  const core = telnetCore();
  render(<TerminalView core={core} />);
  await userEvent.selectOptions(await screen.findByLabelText("Protocolo"), "telnet");
  await userEvent.click(await screen.findByRole("button", { name: "Conectar a LAB-AP" }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const req = (core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[0][0];
  expect(req).toEqual({ name: "LAB-AP", hostId: sampleHosts[1].id, expectedStartupCommand: "", accept: [], rows: expect.any(Number), cols: expect.any(Number) }); // ssh, sin usuario del campo oculto
});

test("elegir en la libreta un host SSH con credencial con el formulario en Telnet devuelve el selector a SSH y no manda protocol", async () => {
  const core = telnetCore();
  render(<TerminalView core={core} />);
  await userEvent.selectOptions(await screen.findByLabelText("Protocolo"), "telnet");
  await userEvent.selectOptions(await screen.findByLabelText("Host de la libreta"), sampleHosts[0].id); // LAB-CORE, con credencial de contraseña
  expect(screen.getByLabelText("Protocolo")).toHaveValue("ssh");
  await userEvent.click(screen.getByRole("button", { name: /Abrir pestaña/ }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  const req = (core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[0][0];
  expect(req).not.toHaveProperty("protocol");
  expect(req).toMatchObject({ address: "10.9.0.1", credentialId: cred.id });
});

test("la marca de un host telnet con credencial avisa del texto claro; en la libreta las opciones dicen Telnet", async () => {
  const core = telnetCore();
  render(<TerminalView core={core} />);
  const li = (await screen.findByRole("button", { name: "Conectar a OLD-SW" })).closest("li")!;
  expect(li).toHaveTextContent("Telnet"); expect(li).not.toHaveTextContent("en claro");
  expect(within(await screen.findByLabelText("Host de la libreta")).getByRole("option", { name: /OLD-SW · 10.8.0.9:23 · Telnet/ })).toBeInTheDocument();
});

test("un host telnet con credencial dice «Telnet · credencial en claro»", async () => {
  const c2 = fakeCore({ ...fakeInventory([{ ...telnetHost, credentialId: cred.id }]), listCredentials: vi.fn(async () => [cred]) });
  render(<TerminalView core={c2} />);
  expect((await screen.findByRole("button", { name: "Conectar a OLD-SW" })).closest("li")).toHaveTextContent("Telnet · credencial en claro");
});

test("la paleta abre un host telnet por terminal-host igual que el clic en la libreta; un id que no existe no abre nada", async () => {
  const core = telnetCore();
  const ui = (inbox: Record<string, Delivery>) => <NavContext.Provider value={{ go: () => {}, inbox }}><TerminalView core={core} /></NavContext.Provider>;
  const view = render(ui({}));
  await screen.findByRole("button", { name: "Conectar a OLD-SW" });
  view.rerender(ui({ "terminal-host": { data: "f".repeat(32), n: 1 } }));
  await waitFor(() => expect(core.listHosts).toHaveBeenCalled());
  view.rerender(ui({ "terminal-host": { data: telnetHost.id, n: 2 } }));
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  expect((core.terminalOpen as ReturnType<typeof vi.fn>).mock.calls[0][0]).toEqual({ name: "OLD-SW", hostId: telnetHost.id, accept: [], rows: expect.any(Number), cols: expect.any(Number) });
});

test("terminal-host presente al montar Terminal: un host SSH con contraseña guardada solo llena el formulario", async () => {
  const core = telnetCore();
  const d: Delivery = { data: sampleHosts[0].id, n: 1 };
  render(<NavContext.Provider value={{ go: () => {}, inbox: { "terminal-host": d } }}><TerminalView core={core} /></NavContext.Provider>);
  await waitFor(() => expect(core.listCredentials).toHaveBeenCalled());
  await waitFor(() => expect(screen.getByLabelText(/^Equipo/)).toHaveValue(sampleHosts[0].address));
  expect(core.terminalOpen).not.toHaveBeenCalled();
});

test("terminal-host: remontar con la misma entrega (Reintentar) no abre otra sesión", async () => {
  const core = telnetCore();
  const d: Delivery = { data: telnetHost.id, n: 1 };
  const ui = <NavContext.Provider value={{ go: () => {}, inbox: { "terminal-host": d } }}><TerminalView core={core} /></NavContext.Provider>;
  const v = render(ui);
  await waitFor(() => expect(core.terminalOpen).toHaveBeenCalledTimes(1));
  v.unmount();
  render(ui);
  await screen.findByRole("button", { name: "Conectar a OLD-SW" });
  await new Promise((r) => setTimeout(r, 50));
  expect(core.terminalOpen).toHaveBeenCalledTimes(1);
});
