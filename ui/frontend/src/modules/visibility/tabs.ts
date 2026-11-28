import type { Key } from "../../lib/i18n/es";

// Pestañas del módulo: las usan la vista y el manifiesto (la paleta las conoce sin cargar la vista).
export const tabs = [
  ["topo", "visibility.sub.topo"], ["snmp", "visibility.sub.snmp"], ["traps", "visibility.sub.traps"], ["flows", "visibility.sub.flows"], ["gnmi", "visibility.sub.gnmi"],
] as const satisfies readonly (readonly [string, Key])[];
