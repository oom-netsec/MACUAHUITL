import type { Key } from "../../lib/i18n/es";

// Pestañas del módulo: las usan la vista y el manifiesto (la paleta las conoce sin cargar la vista).
export const tabs = [
  ["findings", "analysis.sub.findings"], ["diff", "analysis.sub.diff"], ["timeline", "analysis.sub.timeline"],
] as const satisfies readonly (readonly [string, Key])[];
