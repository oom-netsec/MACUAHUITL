import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TransferView } from "./TransferView";
import { fakeCore } from "../../lib/fake";
import { CoreContext } from "../../app/activity";
import type { TransferServeParams } from "./api";

// Servidor unificado: casillas de protocolo, apertura múltiple, fallos parciales y tablero.
const ifaces = [{ name: "eth0", up: true, loopback: false, addresses: ["192.0.2.10/24"], hardwareAddr: "" }];
const byProto = vi.fn(async (p: TransferServeParams) => `run-${p.protocol}`);
const setup = (over = {}) => {
  byProto.mockClear();
  const core = fakeCore({ listInterfaces: vi.fn(async () => ifaces), transferServe: byProto, ...over });
  render(<CoreContext.Provider value={core}><TransferView core={core} /></CoreContext.Provider>);
  return core;
};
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
