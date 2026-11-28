import type { Key } from "../lib/i18n/es";

// Acciones del menú de equipo, compartidas con la paleta Ctrl+K. `navOnly`: solo navega o precarga una vista,
// sin disparar trabajo contra el equipo; la paleta muestra únicamente las que lo tienen en true.
export interface DeviceAction { id: string; label: Key; navOnly: boolean }
export const DEVICE_ACTIONS: DeviceAction[] = [
  { id: "terminal", label: "device.ssh", navOnly: true }, { id: "console", label: "device.console", navOnly: true },
  { id: "ping", label: "device.ping", navOnly: true }, { id: "traceroute", label: "device.traceroute", navOnly: true },
  { id: "backup", label: "device.backup", navOnly: true }, { id: "fleet", label: "device.fleet", navOnly: true },
];
export const paletteDeviceActions = (list: DeviceAction[] = DEVICE_ACTIONS) => list.filter((a) => a.navOnly);

type Go = (id: string, data?: string, channel?: string) => void;
// Ping y traceroute son una sola vista («ping»): el destino va a su buzón y la herramienta al buzón «ping-tool».
export function pickDeviceAction(go: Go, id: string, address: string) {
  if (id !== "traceroute" && id !== "ping") return go(id, address);
  go("ping", address); go("ping", id, "ping-tool"); // siempre la herramienta: «Ping» tras «Traceroute» tiene que desmarcar Traceroute
}
