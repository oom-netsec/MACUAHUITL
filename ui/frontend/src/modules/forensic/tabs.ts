import type { Key } from "../../lib/i18n/es";

// Pestañas del módulo: las usan la vista y el manifiesto (la paleta las conoce sin cargar la vista).
export const tabs = [
  ["msg", "forensic.sec.msg"], ["crash", "forensic.sec.crash"], ["patterns", "forensic.sec.patterns"], ["flap", "forensic.sec.flap"],
  ["debug", "forensic.sec.debug"], ["leak", "forensic.sec.leak"],
] as const satisfies readonly (readonly [string, Key])[];
