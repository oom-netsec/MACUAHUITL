import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TransferView } from "./TransferView";
import { fakeCore } from "../../lib/fake";
import { CoreContext } from "../../app/activity";
import type { TransferReady, TransferServeParams } from "./api";

// Servidor unificado: casillas de protocolo, apertura múltiple, fallos parciales y tablero.
const ifaces = [{ name: "eth0", up: true, loopback: false, addresses: ["192.0.2.10/24"], hardwareAddr: "" }];
const byProto = vi.fn(async (p: TransferServeParams) => `run-${p.protocol}`);
const setup = (over = {}) => {
  byProto.mockClear();
  const core = fakeCore({ listInterfaces: vi.fn(async () => ifaces), transferServe: byProto, ...over });
  render(<CoreContext.Provider value={core}><TransferView core={core} /></CoreContext.Provider>);
  return core;
};
const ready = (o: Partial<TransferReady> = {}): TransferReady => ({
  serverId: "s1", protocol: "tftp", listening: "192.0.2.10:69", hint: "", user: "", password: "", fingerprints: null, recvDir: "", fromDir: "/srv/img", files: [], ...o,
});
const denied = (port: string) => ({
  error: `rpc error: code = FailedPrecondition desc = Linux no deja abrir el puerto ${port}`,
  errorInfo: { code: "FailedPrecondition", reason: "fileserve.err.port_denied", metadata: { port, cmd: `sudo sysctl x=${port}` } },
});
const box = (n: string) => screen.getByRole("checkbox", { name: n });
const pick = (n: string) => userEvent.click(box(n));
const open = () => userEvent.click(screen.getByRole("button", { name: "Abrir servidor" }));
async function fill(...protos: string[]) {
  await screen.findByRole("option", { name: /192.0.2.10/ });
  await userEvent.selectOptions(screen.getByLabelText("IP de escucha"), "192.0.2.10");
  await userEvent.type(screen.getByLabelText(/Carpeta de envío/, { selector: "input" }), "/srv/img");
  for (const p of protos) await pick(p);
}
const SSH = "SSH (SCP/SFTP)";

test("cada casilla muestra su aviso y sus opciones, y desmarcarla los quita", async () => {
  setup();
  expect(screen.queryByText(/FTP manda usuario/)).toBeNull();
  await pick("TFTP");
  expect(screen.getByText(/TFTP va en claro y sin autenticación/)).toBeVisible();
  expect(screen.getByLabelText("Puerto TFTP")).toBeInTheDocument();
  await pick("FTP");
  expect(screen.getByText(/FTP manda usuario/)).toBeVisible();
  expect(screen.getByLabelText("Puerto pasivo mínimo")).toBeInTheDocument();
  expect(screen.getByLabelText("Puerto pasivo máximo")).toBeInTheDocument();
  await pick(SSH);
  expect(screen.getByLabelText("Compatibilidad con IOS antiguo")).toBeInTheDocument();
  await pick("HTTP");
  expect(screen.getByLabelText("Puerto HTTP")).toHaveValue(80);
  for (const n of ["TFTP", "FTP", SSH, "HTTP"]) await pick(n);
  expect(screen.queryByText(/TFTP va en claro/)).toBeNull();
  expect(screen.queryByText(/FTP manda usuario/)).toBeNull();
  expect(screen.queryByLabelText(/^Puerto (TFTP|FTP|SSH|HTTP)/)).toBeNull();
  expect(screen.queryByLabelText("Compatibilidad con IOS antiguo")).toBeNull();
});

test("las opciones de una casilla desmarcada no viajan", async () => {
  const core = setup();
  await fill("FTP", SSH);
  await userEvent.type(screen.getByLabelText("Puerto pasivo mínimo"), "50000");
  await userEvent.type(screen.getByLabelText("Puerto pasivo máximo"), "50010");
  await userEvent.click(screen.getByLabelText("Compatibilidad con IOS antiguo"));
  await pick("FTP"); await pick(SSH); // se ocultan con lo escrito
  await pick("TFTP");
  await open();
  const sent = vi.mocked(core.transferServe).mock.calls.map((c) => c[0] as TransferServeParams);
  expect(sent.map((p) => p.protocol)).toEqual(["tftp"]);
  expect(sent[0]).not.toHaveProperty("passiveMin");
  expect(sent[0].legacySsh).toBe(false);
});

test("el rango pasivo de FTP viaja solo con FTP marcado y completo", async () => {
  const core = setup();
  await fill("FTP");
  await open();
  expect(vi.mocked(core.transferServe).mock.calls[0][0]).not.toHaveProperty("passiveMin"); // vacío: el del núcleo
  await userEvent.type(screen.getByLabelText("Puerto pasivo mínimo"), "50000");
  await open();
  expect(await screen.findByRole("alert")).toHaveTextContent("FTP: El rango pasivo");
  expect(core.transferServe).toHaveBeenCalledTimes(1);
  await userEvent.type(screen.getByLabelText("Puerto pasivo máximo"), "50010");
  await open();
  expect(core.transferServe).toHaveBeenLastCalledWith(expect.objectContaining({ protocol: "ftp", passiveMin: 50000, passiveMax: 50010 }));
});

test("con varios protocolos sale un transferServe por cada uno, con su puerto y los campos compartidos", async () => {
  const core = setup();
  await fill("TFTP", "FTP", SSH);
  await userEvent.clear(screen.getByLabelText("Puerto FTP"));
  await userEvent.type(screen.getByLabelText("Puerto FTP"), "2121");
  await open();
  const sent = vi.mocked(core.transferServe).mock.calls.map((c) => c[0] as TransferServeParams);
  expect(sent.map((p) => [p.protocol, p.listen])).toEqual([["tftp", "192.0.2.10:69"], ["ftp", "192.0.2.10:2121"], ["ssh", "192.0.2.10:22"]]);
  for (const p of sent) expect(p).toMatchObject({ allowAny: false, fromDir: "/srv/img", write: false, seconds: 1800 });
});

test("si un protocolo no pasa la validación no se abre ninguno y se dice de cuál es", async () => {
  const core = setup();
  await fill("TFTP", "FTP");
  await userEvent.clear(screen.getByLabelText("Puerto FTP"));
  await userEvent.type(screen.getByLabelText("Puerto FTP"), "70000");
  await open();
  expect(await screen.findByRole("alert")).toHaveTextContent("FTP: El puerto debe estar entre 1 y 65535");
  expect(core.transferServe).not.toHaveBeenCalled();
  expect(screen.getByLabelText("Puerto FTP").closest("details")!.open).toBe(true);
  expect(screen.getByLabelText("Puerto TFTP").closest("details")!.open).toBe(false);
});

test("con TFTP y recibir, las IP permitidas son obligatorias y salen a la vista", async () => {
  const core = setup();
  await fill("TFTP", "FTP");
  await userEvent.click(screen.getByRole("radio", { name: "Recibir archivos del equipo" }));
  expect(screen.getByLabelText(/IP permitidas/).closest("details")).toBeNull();
  await userEvent.type(screen.getByLabelText("Carpeta de recepción", { selector: "input" }), "/srv/rx");
  await open();
  expect(await screen.findByRole("alert")).toHaveTextContent("TFTP: Recibir por TFTP exige");
  expect(core.transferServe).not.toHaveBeenCalled();
});

test("fallo parcial: FTP termina con done sin ready, TFTP abre y sigue; la lista dice «FTP · 21» con su orden", async () => {
  const core = setup();
  await fill("TFTP", "FTP");
  await open();
  act(() => core.emitTransfer({ runId: "run-tftp", ready: ready() }));
  act(() => core.emitTransfer({ runId: "run-ftp", done: true, ...denied("21") }));
  const list = await screen.findByRole("alert");
  expect(list).toHaveTextContent("FTP · 21: Linux no deja abrir el puerto 21");
  expect(list).not.toHaveTextContent("TFTP ·");
  expect(within(list).getByText("sudo sysctl x=21")).toBeInTheDocument();
  expect(screen.getByRole("group", { name: "TFTP 192.0.2.10:69" })).toBeInTheDocument();
  await open(); // un clic nuevo limpia la lista anterior
  await act(async () => {});
  expect(screen.queryByText("sudo sysctl x=21")).toBeNull();
});

test("el done del bind puede llegar antes de que resuelva la promesa del runId: se reconcilia", async () => {
  let resolveFtp: (id: string) => void = () => {};
  const core = setup({ transferServe: vi.fn((p: TransferServeParams) => (p.protocol === "ftp" ? new Promise<string>((r) => { resolveFtp = r; }) : Promise.resolve(`run-${p.protocol}`))) });
  await fill("TFTP", "FTP");
  await open();
  act(() => core.emitTransfer({ runId: "run-ftp", done: true, ...denied("21") }));
  expect(screen.queryByRole("alert")).toBeNull(); // aún no se sabe de qué protocolo es
  await act(async () => resolveFtp("run-ftp"));
  expect(await screen.findByRole("alert")).toHaveTextContent("FTP · 21: Linux no deja abrir el puerto 21");
});

test("el tope de servidores del núcleo llega como done sin ready y rechaza solo al protocolo que no cupo, con su motivo", async () => {
  const core = setup();
  await fill("TFTP", "HTTP");
  await open();
  act(() => core.emitTransfer({ runId: "run-http", done: true, error: "rpc error: code = ResourceExhausted desc = demasiados servidores abiertos (máximo 4)", errorInfo: { code: "ResourceExhausted", reason: "transfer.svc.max_servers", metadata: { max: "4" } } }));
  const list = await screen.findByRole("alert");
  expect(list).toHaveTextContent("HTTP · 80: demasiados servidores abiertos (máximo 4)");
  expect(list).not.toHaveTextContent("TFTP");
});

test("una promesa de abrir rechazada sin más datos también sale en la lista, solo con su protocolo", async () => {
  setup({ transferServe: vi.fn(async (p: TransferServeParams) => { if (p.protocol === "http") throw new Error("rpc error: code = Internal desc = algo falló"); return `run-${p.protocol}`; }) });
  await fill("TFTP", "HTTP");
  await open();
  const list = await screen.findByRole("alert");
  expect(list).toHaveTextContent("HTTP · 80: algo falló");
  expect(list).not.toHaveTextContent("TFTP");
});

test("dos protocolos que fallan salen en dos líneas, cada una con el suyo", async () => {
  const core = setup();
  await fill("TFTP", "FTP");
  await open();
  act(() => core.emitTransfer({ runId: "run-ftp", done: true, ...denied("21") }));
  act(() => core.emitTransfer({ runId: "run-tftp", done: true, ...denied("69") }));
  const items = within(await screen.findByRole("alert")).getAllByRole("listitem");
  expect(items.map((i) => i.textContent)).toEqual([expect.stringMatching(/^FTP · 21:/), expect.stringMatching(/^TFTP · 69:/)]);
});

// ---- Tablero de servicios activos ----
const hhmm = (ms: number) => new Date(ms).toLocaleTimeString("es", { hour: "2-digit", minute: "2-digit" });
const ln = (over = {}) => ({ Proto: "ftp", Client: "192.0.2.1", File: "a.bin", Bytes: 1, Duration: 1, Result: "ok", dirCode: "read" as const, ...over });
const openBoard = async (readies: Partial<TransferReady>[]) => {
  const core = setup();
  await fill(...readies.map((r) => (r.protocol === "ftp" ? "FTP" : "TFTP")));
  await open();
  act(() => readies.forEach((r, i) => core.emitTransfer({ runId: `run-${r.protocol}`, ready: ready({ serverId: `s${i + 1}`, ...r }) })));
  return core;
};

test("sin servidores abiertos no hay tablero", () => {
  setup();
  expect(screen.queryByRole("table", { name: "Servicios activos" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Detener todo" })).toBeNull();
});

test("con servidores, una tabla con título y una fila por servidor", async () => {
  const core = await openBoard([{ protocol: "tftp", listening: "192.0.2.10:69" }, { protocol: "ftp", listening: "192.0.2.10:21", user: "mac", password: "pw", recvDir: "/rx", fromDir: "" }]);
  const table = screen.getByRole("table", { name: "Servicios activos" });
  expect(within(table).getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Protocolo", "Dirección y puerto", "Subidas", "Hasta", "Transferencias", "Acciones"]);
  const rows = within(table).getAllByRole("row");
  expect(rows).toHaveLength(3);
  expect(rows[1]).toHaveTextContent("TFTP");
  expect(rows[1]).toHaveTextContent("192.0.2.10:69");
  expect(rows[1]).toHaveTextContent("No");
  expect(rows[2]).toHaveTextContent("FTP");
  expect(rows[2]).toHaveTextContent("Sí");
  await userEvent.click(within(rows[2]).getByRole("button", { name: "Copiar Dirección y puerto" }));
  expect(core.copyText).toHaveBeenCalledWith("192.0.2.10:21");
});

test("«Hasta» usa expires del núcleo, con la hora y los minutos que faltan", async () => {
  const exp = Date.now() + 18 * 60_000 - 5_000;
  await openBoard([{ protocol: "tftp", expires: exp }]);
  const row = within(screen.getByRole("table", { name: "Servicios activos" })).getAllByRole("row")[1];
  expect(row).toHaveTextContent(`${hhmm(exp)} (en 18 min)`);
});

test("sin expires, «Hasta» no inventa una hora", async () => {
  await openBoard([{ protocol: "tftp" }]);
  const row = within(screen.getByRole("table", { name: "Servicios activos" })).getAllByRole("row")[1] as HTMLTableRowElement;
  expect(row.cells[3]).toHaveTextContent(/^—$/);
});

test("el contador sube con cada transferencia; las repetidas no cuentan y los rechazos van aparte", async () => {
  const core = await openBoard([{ protocol: "ftp", listening: "192.0.2.10:21" }]);
  const cell = () => (within(screen.getByRole("table", { name: "Servicios activos" })).getAllByRole("row")[1] as HTMLTableRowElement).cells[4];
  expect(cell()).toHaveTextContent(/^0$/);
  act(() => {
    core.emitTransfer({ runId: "run-ftp", line: ln() });
    core.emitTransfer({ runId: "run-ftp", line: ln({ File: "b.bin" }) });
    core.emitTransfer({ runId: "run-ftp", line: ln({ Rejected: true, Cause: "repeat", Error: "repetida" }) });
    core.emitTransfer({ runId: "run-ftp", line: ln({ Result: "error", Rejected: true, Error: "no publicado" }) });
  });
  await waitFor(() => expect(cell()).toHaveTextContent("2 (1 rechazada)"));
});

test("«Detener» de una fila llama transferStop con su serverId y la saca del tablero", async () => {
  const core = await openBoard([{ protocol: "tftp", listening: "192.0.2.10:69" }, { protocol: "ftp", listening: "192.0.2.10:21" }]);
  await userEvent.click(screen.getByRole("button", { name: "Detener FTP 192.0.2.10:21" }));
  expect(core.transferStop).toHaveBeenCalledTimes(1);
  expect(core.transferStop).toHaveBeenCalledWith("s2");
  await waitFor(() => expect(within(screen.getByRole("table", { name: "Servicios activos" })).getAllByRole("row")).toHaveLength(2));
});

test("«Detener todo» detiene todos y reporta cuál falló", async () => {
  const core = await openBoard([{ protocol: "tftp", listening: "192.0.2.10:69" }, { protocol: "ftp", listening: "192.0.2.10:21" }]);
  vi.mocked(core.transferStop).mockImplementation(async (id: string) => { if (id === "s2") throw new Error("ya cerrado"); return true; });
  await userEvent.click(screen.getByRole("button", { name: "Detener todo" }));
  expect(core.transferStop).toHaveBeenCalledWith("s1");
  expect(core.transferStop).toHaveBeenCalledWith("s2");
  expect(await screen.findByRole("alert")).toHaveTextContent("FTP 192.0.2.10:21: ya cerrado");
  const rows = within(screen.getByRole("table", { name: "Servicios activos" })).getAllByRole("row");
  expect(rows).toHaveLength(2); // el que se detuvo salió; el que falló sigue
  expect(rows[1]).toHaveTextContent("FTP");
});

test("«Ver detalle» enfoca la tarjeta de ese servidor", async () => {
  await openBoard([{ protocol: "tftp", listening: "192.0.2.10:69" }, { protocol: "ftp", listening: "192.0.2.10:21" }]);
  await userEvent.click(screen.getByRole("button", { name: "Ver detalle de FTP 192.0.2.10:21" }));
  expect(screen.getByRole("group", { name: "FTP 192.0.2.10:21" })).toHaveFocus();
});

test("la tarjeta de SSH dice «SSH (SCP/SFTP)» y da las órdenes de scp y sftp; con un solo subprotocolo, solo ese", async () => {
  const core = setup();
  act(() => core.emitTransfer({ runId: "r1", ready: ready({ protocol: "ssh", listening: "192.0.2.10:22", user: "mac", password: "pw", files: ["c4.bin"], subprotocol: "" }) }));
  const card = await screen.findByRole("group", { name: "SSH (SCP/SFTP) 192.0.2.10:22" });
  expect(within(card).getByRole("log", { name: "Comandos de IOS" }).textContent).toBe("copy scp://mac@192.0.2.10/c4.bin flash:\ncopy sftp://mac@192.0.2.10/c4.bin flash:");
  act(() => core.emitTransfer({ runId: "r2", ready: ready({ serverId: "s2", protocol: "ssh", listening: "192.0.2.10:2222", user: "mac", password: "pw", files: ["c4.bin"], subprotocol: "sftp" }) }));
  const one = await screen.findByRole("group", { name: "SSH (SFTP) 192.0.2.10:2222" });
  expect(within(one).getByRole("log", { name: "Comandos de IOS" }).textContent).toBe("copy sftp://mac@192.0.2.10/c4.bin flash:");
  const rows = within(screen.getByRole("table", { name: "Servicios activos" })).getAllByRole("row");
  expect(rows[1]).toHaveTextContent("SSH (SCP/SFTP)");
  expect(rows[2]).toHaveTextContent("SSH (SFTP)");
});

test("un error de campo compartido (minutos) sale sin el prefijo de un protocolo", async () => {
  const core = setup();
  await fill("TFTP", "FTP");
  await userEvent.clear(screen.getByLabelText("Duración (minutos)"));
  await userEvent.type(screen.getByLabelText("Duración (minutos)"), "0");
  await open();
  const a = await screen.findByRole("alert");
  expect(a).toHaveTextContent("La duración debe ser de 1 a 1440 minutos.");
  expect(a.textContent).not.toMatch(/^(TFTP|FTP)/);
  expect(core.transferServe).not.toHaveBeenCalled();
});

test("dos protocolos con el mismo puerto no se abren y se dice cuál", async () => {
  const core = setup();
  await fill("FTP", SSH);
  await userEvent.clear(screen.getByLabelText("Puerto FTP"));
  await userEvent.type(screen.getByLabelText("Puerto FTP"), "22");
  await open();
  expect(await screen.findByRole("alert")).toHaveTextContent("Dos protocolos usan el mismo puerto (22)");
  expect(core.transferServe).not.toHaveBeenCalled();
});

test("un fallo que llega de un clic anterior no entra a la lista del clic actual", async () => {
  let n = 0;
  const core = setup({ transferServe: vi.fn(async (p: TransferServeParams) => `run-${p.protocol}-${n++}`) });
  await fill("TFTP", "FTP");
  await open();
  await open();
  act(() => core.emitTransfer({ runId: "run-ftp-1", done: true, ...denied("21") })); // del primer clic
  await act(async () => {});
  expect(screen.queryByRole("alert")).toBeNull();
  act(() => core.emitTransfer({ runId: "run-ftp-3", done: true, ...denied("21") })); // del clic actual
  expect(await screen.findByRole("alert")).toHaveTextContent("FTP · 21");
});

test("«Detener todo» se deshabilita mientras corre y el error de parada se limpia al quedar sin servidores", async () => {
  const core = await openBoard([{ protocol: "tftp", listening: "192.0.2.10:69" }, { protocol: "ftp", listening: "192.0.2.10:21" }]);
  let release: (v: boolean) => void = () => {};
  vi.mocked(core.transferStop).mockImplementation((id: string) => (id === "s1" ? new Promise<boolean>((r) => { release = r; }) : Promise.reject(new Error("ya cerrado"))));
  await userEvent.click(screen.getByRole("button", { name: "Detener todo" }));
  expect(screen.getByRole("button", { name: "Detener todo" })).toBeDisabled();
  await act(async () => release(true));
  expect(await screen.findByRole("alert")).toHaveTextContent("ya cerrado");
  expect(screen.getByRole("button", { name: "Detener todo" })).toBeEnabled();
  vi.mocked(core.transferStop).mockResolvedValue(true);
  await userEvent.click(screen.getByRole("button", { name: "Detener FTP 192.0.2.10:21" }));
  await waitFor(() => expect(screen.queryByRole("table", { name: "Servicios activos" })).toBeNull());
  expect(screen.queryByText(/ya cerrado/)).toBeNull();
});

test("el legacy pedido en cada clic es el de su runId aunque cambie la casilla después", async () => {
  let n = 0;
  const core = setup({ transferServe: vi.fn(async (p: TransferServeParams) => `run-${p.protocol}-${n++}`) });
  await fill(SSH);
  await userEvent.click(screen.getByLabelText("Compatibilidad con IOS antiguo"));
  await open();
  await userEvent.click(screen.getByLabelText("Compatibilidad con IOS antiguo")); // se apaga para el clic siguiente
  await open();
  act(() => core.emitTransfer({ runId: "run-ssh-0", ready: ready({ protocol: "ssh", listening: "192.0.2.10:22" }) }));
  act(() => core.emitTransfer({ runId: "run-ssh-1", ready: ready({ serverId: "s2", protocol: "ssh", listening: "192.0.2.10:2222" }) }));
  expect(await screen.findAllByText(/algoritmos SSH débiles/)).toHaveLength(1);
  expect(within(screen.getByRole("group", { name: "SSH (SCP/SFTP) 192.0.2.10:22" })).getByText(/algoritmos SSH débiles/)).toBeInTheDocument();
});
