import type { Key } from "../../lib/i18n/es";

// Pestañas del módulo: las usan la vista y el manifiesto (la paleta las conoce sin cargar la vista).
export const tabs = [
  ["result", "fleet.sub.result"], ["trace", "fleet.sub.trace"], ["path", "fleet.sub.path"], ["health", "fleet.sub.health"],
  ["summary", "fleet.sub.summary"], ["capacity", "fleet.sub.capacity"], ["inventory", "fleet.sub.inventory"],
] as const satisfies readonly (readonly [string, Key])[];
