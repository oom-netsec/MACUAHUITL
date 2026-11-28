import type { Key } from "../../lib/i18n/es";

// Pestañas del módulo: las usan la vista y el manifiesto (la paleta las conoce sin cargar la vista).
export const tabs = [
  ["prepost", "change.sub.prepost"], ["upgrade", "change.sub.upgrade"], ["compliance", "change.sub.compliance"],
] as const satisfies readonly (readonly [string, Key])[];
