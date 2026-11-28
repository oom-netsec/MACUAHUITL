import type { Key } from "../../lib/i18n/es";

// Pestañas del módulo: las usan la vista y el manifiesto (la paleta las conoce sin cargar la vista).
export const tabs = [
  ["subnet", "calc.sub.subnet"], ["vlsm", "calc.sub.vlsm"], ["summarize", "calc.sub.summarize"], ["wildcard", "calc.sub.wildcard"], ["ipv6", "calc.sub.ipv6"],
  ["mtu", "calc.sub.mtu"], ["tcp", "calc.sub.tcp"], ["dscp", "calc.sub.dscp"], ["optics", "calc.sub.optics"], ["bgp", "calc.sub.bgp"],
] as const satisfies readonly (readonly [string, Key])[];
