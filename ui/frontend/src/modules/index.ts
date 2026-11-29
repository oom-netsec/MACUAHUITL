import type { IconName } from "../components/Icon";
import type { Key } from "../lib/i18n/es";
import { tabs as transferTabs } from "./transfer/tabs";
import { tabs as calcTabs } from "./calc/tabs";
import { tabs as visibilityTabs } from "./visibility/tabs";
import { tabs as fleetTabs } from "./fleet/tabs";
import { tabs as runsTabs } from "./analysis/tabs";
import { tabs as changeTabs } from "./change/tabs";
import { tabs as securityTabs } from "./security/tabs";
import { tabs as forensicTabs } from "./forensic/tabs";
import { tabs as scriptsTabs } from "./scripts/tabs";
import { lazyView, type LazyViewFn } from "./lazy";

// Manifiesto de módulos (ADR 0008 §2): la barra lateral y el área de contenido salen de esta lista.
// Agregar un módulo a la app es una línea aquí (más sus archivos y las claves `nav.*` en i18n). Cada vista se
// carga bajo demanda con lazyView (ADR 0009 §6): su código se descarga la primera vez que se abre.
// Los que comparten `group` se muestran juntos en el panel flotante de ese grupo, en este orden.
export const groups = {
  access: { label: "nav.access", icon: "terminal" },
  diag: { label: "nav.diag", icon: "pulse" },
  analysis: { label: "nav.analysis", icon: "layers" },
  ops: { label: "nav.ops", icon: "ops" },
  utils: { label: "nav.utils", icon: "tools" },
} satisfies Record<string, { label: Key; icon: IconName }>;

export interface ModuleDef {
  id: string; // también es la clave de navegación entre módulos (useNav)
  label: Key;
  icon?: IconName; // solo los que van sueltos en la barra; los de un grupo no lo usan
  group?: keyof typeof groups;
  bottom?: boolean; // abajo de la barra, separado
  tabs?: readonly (readonly [string, Key | null])[]; // subpestañas (<id>-tab): la paleta las lista sin cargar la vista
  view: LazyViewFn;
}

export const modules: ModuleDef[] = [
  { id: "patrol", label: "nav.patrol", icon: "patrol", view: lazyView(() => import("./patrol/PatrolView"), "PatrolView") },
  { id: "terminal", label: "nav.ssh", group: "access", view: lazyView(() => import("./terminal/TerminalView"), "TerminalView") },
  { id: "console", label: "nav.console", group: "access", view: lazyView(() => import("./console/ConsoleView"), "ConsoleView") },
  { id: "transfer", label: "nav.transfer", group: "access", tabs: transferTabs, view: lazyView(() => import("./transfer/TransferView"), "TransferView") },
  { id: "ping", label: "nav.pingTrace", group: "diag", view: lazyView(() => import("./diag/PingTraceView"), "PingTraceView") },
  { id: "nmap", label: "nav.nmap", group: "diag", view: lazyView(() => import("./diag/DiagView"), "DiagView", { tool: "nmap" }) },
  { id: "iperf3", label: "nav.iperf3", group: "diag", view: lazyView(() => import("./diag/DiagView"), "DiagView", { tool: "iperf3" }) },
  { id: "capture", label: "nav.capture", group: "diag", view: lazyView(() => import("./diag/DiagView"), "DiagView", { tool: "pcap" }) },
  { id: "pcap", label: "nav.pcap", group: "analysis", view: lazyView(() => import("./tools/ToolsView"), "PcapPanel") },
  { id: "acl", label: "nav.acl", group: "analysis", view: lazyView(() => import("./acl/AclView"), "AclView") },
  { id: "dns", label: "nav.dns", group: "analysis", view: lazyView(() => import("./tools/ToolsView"), "DnsPanel") },
  { id: "tls", label: "nav.tls", group: "analysis", view: lazyView(() => import("./tools/ToolsView"), "TlsPanel") },
  { id: "runs", label: "nav.runs", group: "analysis", tabs: runsTabs, view: lazyView(() => import("./analysis/AnalysisView"), "AnalysisView") },
  { id: "drift", label: "nav.drift", group: "analysis", view: lazyView(() => import("./drift/DriftView"), "DriftView") },
  { id: "cleaner", label: "nav.cleaner", group: "analysis", view: lazyView(() => import("./cleaner/CleanerView"), "CleanerView") },
  { id: "fleet", label: "nav.fleet", group: "analysis", tabs: fleetTabs, view: lazyView(() => import("./fleet/FleetView"), "FleetView") },
  { id: "change", label: "nav.change", group: "ops", tabs: changeTabs, view: lazyView(() => import("./change/ChangeView"), "ChangeView") },
  { id: "adhoc", label: "nav.adhoc", group: "ops", view: lazyView(() => import("./adhoc/AdhocView"), "AdhocView") },
  { id: "ports", label: "nav.ports", group: "ops", view: lazyView(() => import("./ports/PortsView"), "PortsView") },
  { id: "snippets", label: "nav.snippets", group: "ops", view: lazyView(() => import("./snippets/SnippetsView"), "SnippetsView") },
  { id: "credrotate", label: "nav.credrotate", group: "ops", view: lazyView(() => import("./credrotate/CredRotateView"), "CredRotateView") },
  { id: "backup", label: "nav.backup", group: "ops", view: lazyView(() => import("./backup/BackupView"), "BackupView") },
  { id: "security", label: "nav.security", icon: "shield", tabs: securityTabs, view: lazyView(() => import("./security/SecurityView"), "SecurityView") },
  { id: "hash", label: "nav.hash", group: "utils", view: lazyView(() => import("./hash/HashView"), "HashView") },
  { id: "calc", label: "nav.calc", group: "utils", tabs: calcTabs, view: lazyView(() => import("./calc/CalcView"), "CalcView") },
  { id: "visibility", label: "nav.visibility", icon: "eye", tabs: visibilityTabs, view: lazyView(() => import("./visibility/VisibilityView"), "VisibilityView") },
  { id: "syslog", label: "nav.syslog", icon: "syslog", view: lazyView(() => import("./tools/ToolsView"), "SyslogPanel") },
  { id: "forensic", label: "nav.forensic", group: "analysis", tabs: forensicTabs, view: lazyView(() => import("./forensic/ForensicView"), "ForensicView") },
  { id: "vault", label: "nav.vault", icon: "lock", bottom: true, view: lazyView(() => import("./vault/VaultView"), "VaultView") },
  { id: "audit", label: "nav.audit", icon: "audit", bottom: true, view: lazyView(() => import("./audit/AuditView"), "AuditView") },
  { id: "scripts", label: "nav.scripts", group: "utils", tabs: scriptsTabs, view: lazyView(() => import("./scripts/ScriptsView"), "ScriptsView") },
  { id: "settings", label: "nav.settings", icon: "settings", bottom: true, view: lazyView(() => import("./settings/SettingsView"), "SettingsView") },
  { id: "hosts", label: "nav.hosts", group: "access", view: lazyView(() => import("./inventory/HostsView"), "HostsView") },
  { id: "review", label: "nav.review", group: "analysis", view: lazyView(() => import("./review/ReviewView"), "ReviewView") },
];
