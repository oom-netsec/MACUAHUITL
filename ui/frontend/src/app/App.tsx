import { Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { CoreAPI, CoreStatus } from "../lib/core";
import { BusyContext, CoreContext, ModuleIdContext, NavContext, type Delivery } from "./activity";
import { groups, modules } from "../modules";
import { Sidebar } from "./Sidebar";
import { StatusBar } from "./StatusBar";
import { CommandPalette, rememberRecent, type PaletteAction } from "./CommandPalette";
import { ShortcutsDialog } from "./ShortcutsDialog";
import { assistOwner, useShellStatus } from "./useShellStatus";
import { Icon } from "../components/Icon";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { I18nProvider, useLang, useSetLang, useT } from "../lib/i18n";
import { setTheme } from "../lib/theme";
import { paletteKey } from "../lib/platform";
import { vaultChanged } from "../lib/vaultSignal";

// `chrome` son los controles de la ventana sin marco; las pruebas no los necesitan.
// `initial` abre otro módulo al arrancar (vista previa y capturas).
export function App(props: { core: CoreAPI; chrome?: ReactNode; initial?: string }) {
  // El núcleo habla el idioma de la interfaz; un fallo al avisarle no debe romper nada. Las llamadas van en fila: dos llamadas de
  // Wails no llegan en orden y el núcleo debe quedar con el último idioma elegido.
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const sync = (l: string) => (queue.current = queue.current.then(() => props.core.setPreference("ui.language", l)).catch(() => {}));
  return <I18nProvider onLang={sync}><Shell {...props} resync={sync} /></I18nProvider>;
}

const collapsedKey = "macuahuitl.barra-contraida";
const readCollapsed = () => { try { return localStorage.getItem(collapsedKey) === "1"; } catch { return false; } };

function Shell({ core, chrome, initial, resync }: { core: CoreAPI; chrome?: ReactNode; initial?: string; resync: (l: string) => unknown }) {
  const t = useT();
  const setLang = useSetLang();
  const [status, setStatus] = useState<CoreStatus>("connected");
  const start = modules.some((m) => m.id === initial) ? initial! : modules[0].id;
  const [current, setCurrent] = useState(start);
  // Un módulo visitado se queda montado (oculto) para no perder su salida ni sus tareas en vivo.
  const [visited, setVisited] = useState(() => new Set([start]));
  const [busy, setBusy] = useState<Set<string>>(new Set());
  const busyCount = useRef(new Map<string, number>());
  const busySetters = useRef(new Map<string, (b: boolean) => void>());
  const [inbox, setInbox] = useState<Record<string, Delivery>>({});
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const [palette, setPalette] = useState(false);
  const [shortcuts, setShortcuts] = useState(false);
  const content = useRef<HTMLDivElement>(null);
  const history = useRef({ back: [] as string[], fwd: [] as string[] });
  const shell = useShellStatus(core);
  // Marca de rendimiento: el shell ya está montado (la mide la prueba de presupuestos en WebKitGTK).
  useEffect(() => { performance.mark("macuahuitl:shell"); }, []);


  // Cada módulo empieza arriba: el desplazamiento del anterior no se hereda.
  // useLayoutEffect: corre antes que los efectos de la vista, así una entrega que lleva a una sección (useInbox) no queda pisada.
  useLayoutEffect(() => { if (content.current) content.current.scrollTop = 0; }, [current]);

  // Respuesta y evento llegan por canales distintos: una respuesta de coreStatus no pisa un evento que llegó después de pedirla.
  const events = useRef(0);
  const recheck = useCallback(() => {
    const seen = events.current;
    const set = (s: CoreStatus) => { if (events.current === seen) setStatus(s); };
    core.coreStatus().then(set).catch(() => set("disconnected"));
  }, [core]);
  useEffect(() => {
    const off = core.onStatus((s) => { events.current++; setStatus(s); });
    recheck(); // el primer core:status pudo salir antes de que existiera la ventana
    return off;
  }, [core, recheck]);
  // El núcleo pudo no estar al arrancar o reiniciarse: al volver se le manda otra vez el idioma.
  const lang = useLang();
  const down = useRef(false);
  useEffect(() => {
    if (status !== "connected") down.current = true;
    // Además las vistas recargan: un núcleo que vuelve puede traer la bóveda en otro estado, y lo que falló al abrir se reintenta.
    else if (down.current) { down.current = false; void resync(lang); vaultChanged(); }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- solo cuando cambia el estado del núcleo
  }, [status]);

  const busySetter = (id: string) => {
    let f = busySetters.current.get(id);
    if (!f) {
      // Contador por módulo: varios componentes pueden estar ocupados a la vez y el último en terminar no apaga a los demás.
      f = (b) => {
        const c = Math.max(0, (busyCount.current.get(id) ?? 0) + (b ? 1 : -1));
        busyCount.current.set(id, c);
        setBusy((s) => {
          if (s.has(id) === c > 0) return s;
          const n = new Set(s);
          if (c > 0) n.add(id); else n.delete(id);
          return n;
        });
      };
      busySetters.current.set(id, f);
    }
    return f;
  };
  const show = (id: string) => {
    setCurrent(id);
    setVisited((v) => (v.has(id) ? v : new Set(v).add(id)));
    rememberRecent(id);
  };
  const currentRef = useRef(current);
  currentRef.current = current;
  const select = useCallback((id: string) => {
    if (currentRef.current !== id) { history.current.back.push(currentRef.current); history.current.fwd = []; }
    show(id);
  }, []);
  const step = (dir: "back" | "fwd") => {
    const h = history.current;
    const to = (dir === "back" ? h.back : h.fwd).pop();
    if (!to) return;
    (dir === "back" ? h.fwd : h.back).push(current);
    show(to);
  };
  const go = useCallback((id: string, data?: string, channel = id) => {
    if (data !== undefined) setInbox((b) => ({ ...b, [channel]: { data, n: (b[channel]?.n ?? 0) + 1 } }));
    select(id);
  }, [select]);
  // Valor estable: si no, cada render del shell vuelve a renderizar todas las vistas montadas que usan useNav.
  const nav = useMemo(() => ({ go, inbox }), [go, inbox]);
  const toggleSidebar = useCallback(() => setCollapsed((c) => {
    try { localStorage.setItem(collapsedKey, c ? "0" : "1"); } catch { /* sin persistencia */ }
    return !c;
  }), []);

  // Atajos globales (ADR 0009 §3). Ctrl+Enter nunca actúa dentro del modo asistido.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // Tecla mantenida: un atajo no se repite (dos Ctrl+Enter abrirían dos sesiones), y Ctrl+Enter repetido tampoco llega al formulario.
      if (e.repeat) { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") e.preventDefault(); return; }
      if ((e.target as Element | null)?.closest?.(".xterm")) return; // en una terminal SSH todas las teclas son del equipo; se sale con Ctrl+Mayús+K
      if (document.querySelector(".dialog[aria-modal=true]")) return; // con una ventana de detalles abierta no corren los atajos de la app
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
      else if (mod && e.key.toLowerCase() === "b") { e.preventDefault(); toggleSidebar(); }
      else if (mod && e.key === "/") { e.preventDefault(); setShortcuts(true); }
      else if (e.altKey && (e.key === "ArrowLeft" || e.key === "ArrowRight")) { e.preventDefault(); step(e.key === "ArrowLeft" ? "back" : "fwd"); }
      else if (mod && e.key === "Enter") {
        // Ya lo atendió alguien (la paleta abre el módulo con Enter) o hay un diálogo encima: no se ejecuta nada.
        if (e.defaultPrevented || document.querySelector("[aria-modal=true]")) return;
        const view = document.querySelector(".view:not([hidden])");
        if (!view || view.querySelector("[data-assist]")) return;
        // Un primario dentro de un <details> plegado no está a la vista: no se dispara sin que la persona lo vea.
        const pick = (root: Element | null | undefined) => [...(root?.querySelectorAll<HTMLButtonElement>("button.primary:not(:disabled):not(.danger), button[type=submit]:not(:disabled):not(.danger)") ?? [])].find((b) => !b.closest("details:not([open]), [hidden]") && !(b.closest(".ssh-auth") && !b.closest(".ssh-auth")?.contains(document.activeElement))); // un panel de preguntas del equipo solo se envía con el foco dentro // ni plegado ni en un panel oculto (p. ej. la otra pestaña de Transferencias)
        // Primero el primario de la sección o el formulario donde está el foco; si no hay, el de la vista.
        const near = document.activeElement?.closest("form, section:not(.page)");
        const b = (near && view.contains(near) && pick(near)) || pick(view);
        if (b) { e.preventDefault(); b.click(); }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  });

  const actions: PaletteAction[] = useMemo(() => [
    { id: "theme-dark", labelKey: "shell.action.themeDark", icon: "theme", run: () => setTheme("dark") },
    { id: "theme-light", labelKey: "shell.action.themeLight", icon: "theme", run: () => setTheme("light") },
    { id: "theme-system", labelKey: "shell.action.themeSystem", icon: "theme", run: () => setTheme("system") },
    { id: "lang-es", labelKey: "shell.action.langEs", icon: "command", run: () => setLang("es") },
    { id: "lang-en", labelKey: "shell.action.langEn", icon: "command", run: () => setLang("en") },
    { id: "sidebar", labelKey: "shell.action.sidebar", icon: "sidebar", keys: "Ctrl B", run: toggleSidebar },
    { id: "patrol-new", labelKey: "shell.action.patrolNew", icon: "patrol", run: () => go("patrol", "new", "patrol-focus") },
    { id: "vault-backup", labelKey: "shell.action.vaultBackup", icon: "lock", run: () => go("vault", "backup", "vault-focus") },
    { id: "lock", labelKey: "shell.action.lockVault", icon: "lock", run: () => { core.vaultLock().then(vaultChanged, () => {}); } },
    { id: "shortcuts", labelKey: "shell.action.shortcuts", icon: "keyboard", keys: "Ctrl /", run: () => setShortcuts(true) },
  ], [core, go, setLang, toggleSidebar]);

  const mod = modules.find((m) => m.id === current)!;
  const assist = shell.assist;
  const owner = assist ? assistOwner(assist.runId) : "";
  const devices = assist?.devices?.length ?? 0;

  return (
    <CoreContext.Provider value={core}>
    <div className="app" data-collapsed={collapsed}>
      <Sidebar current={current} busy={busy} onSelect={select} collapsed={collapsed} onToggle={toggleSidebar} />
      <div className="main">
        <div className="titlebar">
          <nav className="crumb" aria-label={t("shell.where")}>
            {mod.group && <>{t(groups[mod.group].label)}<span className="sep" aria-hidden="true">›</span></>}<b>{t(mod.label)}</b>
          </nav>
          <button className="search-trigger" onClick={() => setPalette(true)}>
            <Icon name="search" /><span>{t("shell.search")}</span><kbd>{paletteKey()}</kbd>
          </button>
          <div className="titlebar-end">{chrome}</div>
        </div>
        {assist && (
          <div className="assist-strip" role="alert">
            <Icon name="alert" />
            {devices ? t("shell.assist.strip", { n: devices }) : t("shell.assist.strip.any")}
            {owner && <button className="sm" onClick={() => go(owner)}>{t("shell.assist.go")}</button>}
          </div>
        )}
        <div className="content" ref={content}>
          {status === "disconnected" && (
            <div role="alert" className="notice error">
              <Icon name="error" /><div className="notice-body">{t("shell.coreDown")} <code>{t("shell.coreDown.cmd")}</code></div>
            </div>
          )}
          <NavContext.Provider value={nav}>
            <main>
              {modules.filter((m) => visited.has(m.id)).map((m) => (
                <div key={m.id} className="view" hidden={m.id !== current}>
                  <ModuleIdContext.Provider value={m.id}>
                    <BusyContext.Provider value={busySetter(m.id)}><ErrorBoundary><Suspense fallback={<Loading />}>{m.view(core)}</Suspense></ErrorBoundary></BusyContext.Provider>
                  </ModuleIdContext.Provider>
                </div>
              ))}
            </main>
          </NavContext.Provider>
        </div>
      </div>
      <StatusBar core={status} shell={shell} busy={[...busy]} onGo={go} onRecheck={recheck} onShortcuts={() => setShortcuts(true)} />
      {palette && <CommandPalette onGo={go} onClose={() => setPalette(false)} actions={actions} />}
      {shortcuts && <ShortcutsDialog onClose={() => setShortcuts(false)} />}
    </div>
    </CoreContext.Provider>
  );
}

// Mientras llega el código de una vista diferida: bloques estáticos, sin animación.
function Loading() {
  const t = useT();
  return <div className="skeleton" role="status" aria-label={t("shell.loading")}><i /><i /><i /></div>;
}
