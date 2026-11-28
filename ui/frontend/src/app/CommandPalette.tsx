import { useContext, useEffect, useId, useMemo, useRef, useState } from "react";
import { CoreContext } from "./activity";
import { paletteDeviceActions, pickDeviceAction } from "../components/deviceActions";
import type { Host } from "../modules/inventory/api";
import { groups, modules } from "../modules";
import { aliases } from "../modules/aliases";
import { Icon, type IconName } from "../components/Icon";
import { useT } from "../lib/i18n";
import { es, type Key } from "../lib/i18n/es";
import { en } from "../lib/i18n/en";

export interface PaletteAction { id: string; labelKey: Key; icon: IconName; keys?: string; run: () => void }
interface Entry { id: string; label: string; detail: string; icon: IconName; keys?: string; run: () => void; hay: string; names: string[]; open?: () => void }

const recentKey = "macuahuitl.recientes";
export function rememberRecent(id: string) {
  try {
    const prev = JSON.parse(localStorage.getItem(recentKey) ?? "[]") as string[];
    localStorage.setItem(recentKey, JSON.stringify([id, ...prev.filter((x) => x !== id)].slice(0, 5)));
  } catch { /* sin almacenamiento: sin recientes */ }
}
function recents(): string[] {
  try { return JSON.parse(localStorage.getItem(recentKey) ?? "[]") as string[]; } catch { return []; }
}

// Sin acentos ni mayúsculas: "boveda" encuentra "Bóveda".
const norm = (s: string) => s.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
// Se busca en los dos idiomas a la vez: un ingeniero puede pensar "credentials" con la app en español.
const both = (k: Key) => `${es[k]} ${en[k]}`;
// Los nombres en los dos idiomas, para puntuar por prefijo sin importar el idioma de la interfaz.
const namesOf = (...ks: Key[]) => [norm(ks.map((k) => es[k]).join(" › ")), norm(ks.map((k) => en[k]).join(" › "))];

// 0 empieza con la palabra, 1 alguna palabra del nombre, 2 contenida (o alias), 3 letras en orden («clsub»); 9 no coincide.
const subseq = (w: string, s: string) => { let i = 0; for (const c of s) if (c === w[i] && ++i === w.length) return true; return false; };
function score(e: Entry, w: string) {
  let best = e.hay.includes(w) ? 2 : 9;
  for (const n of e.names) best = Math.min(best, n.startsWith(w) ? 0 : n.split(/[\s›]+/).some((p) => p.startsWith(w)) ? 1 : n.includes(w) ? 2 : w.length > 2 && subseq(w, n) ? 3 : 9);
  return best;
}

// Paleta de comandos (Ctrl+K): ir a cualquier módulo o lanzar una acción. Patrón combobox + listbox (WAI-ARIA).
export function CommandPalette({ onGo, onClose, actions }: { onGo: (id: string, data?: string, channel?: string) => void; onClose: () => void; actions: PaletteAction[] }) {
  const t = useT();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const listId = useId();
  const back = useRef<Element | null>(null);
  const core = useContext(CoreContext);
  const [host, setHost] = useState<Host | null>(null); // segundo nivel: acciones de un equipo de la libreta
  const [hosts, setHosts] = useState<Host[]>([]);
  const [searching, setSearching] = useState(false);
  const req = useRef(0); // número de petición: una respuesta vieja no pisa a una nueva

  // Equipos de la libreta: desde 2 caracteres, con espera de 150 ms, máximo 8. Sin núcleo o con error no hay sección ni mensaje.
  useEffect(() => {
    const n = ++req.current;
    const query = q.trim();
    if (!core || host || query.length < 2) { setHosts([]); setSearching(false); return; }
    setSearching(true);
    const timer = setTimeout(() => {
      core.listHosts({ query }).then((l) => { if (n === req.current) { setHosts(l.slice(0, 8)); setSearching(false); } }, () => { if (n === req.current) { setHosts([]); setSearching(false); } });
    }, 150);
    return () => clearTimeout(timer);
  }, [q, core, host]);

  useEffect(() => {
    back.current = document.activeElement;
    input.current?.focus();
    return () => {
      (back.current as HTMLElement | null)?.focus?.();
      // Si el control de origen ya no existe (la navegación lo desmontó u ocultó), el foco va al título de la vista nueva.
      if (document.activeElement === document.body || document.activeElement === null) {
        const h = document.querySelector<HTMLElement>(".view:not([hidden]) h1");
        if (h) { h.tabIndex = -1; h.focus(); }
      }
    };
  }, []);

  // Cada módulo seguido de sus subpestañas; sin búsqueda solo se listan los módulos.
  const mods: Entry[] = useMemo(() => modules.flatMap((m) => {
    const g = m.group ? groups[m.group] : null;
    const icon = m.icon ?? g?.icon ?? "chevron";
    const head: Entry = {
      id: m.id, label: t(m.label), detail: g ? t(g.label) : "", icon,
      run: () => onGo(m.id), hay: norm(`${both(m.label)} ${g ? both(g.label) : ""} ${m.id} ${aliases[m.id] ?? ""}`), names: namesOf(m.label),
    };
    const tabs: Entry[] = (m.tabs ?? []).map(([id, k]) => ({
      id: `${m.id}/${id}`, label: `${t(m.label)} › ${k ? t(k) : id}`, detail: g ? t(g.label) : "", icon,
      run: () => onGo(m.id, id, `${m.id}-tab`), hay: norm(`${both(m.label)} ${k ? both(k) : id} ${aliases[`${m.id}/${id}`] ?? ""}`),
      names: k ? namesOf(m.label, k) : [norm(`${es[m.label]} › ${id}`), norm(`${en[m.label]} › ${id}`)],
    }));
    return [head, ...tabs];
  }), [t, onGo]);
  const acts: Entry[] = useMemo(() => actions.map((a) => ({ id: a.id, label: t(a.labelKey), detail: "", icon: a.icon, keys: a.keys, run: a.run, hay: norm(both(a.labelKey)), names: namesOf(a.labelKey) })), [actions, t]);

  // Nombre, dirección y protocolo; nunca la credencial ni las notas.
  const hostEntries: Entry[] = useMemo(() => hosts.map((h) => ({
    id: `host:${h.id}`, label: h.name, detail: `${h.address} · ${h.protocol}`, icon: "terminal", hay: "", names: [],
    run: () => {}, open: () => { setHost(h); setQ(""); setSel(0); },
  })), [hosts]);
  // Acciones del equipo elegido: las del menú de equipo que solo navegan, y copiar la IP (local).
  const hostActs: Entry[] = useMemo(() => {
    if (!host) return [];
    const mk = (id: string, k: Key, run: () => void): Entry => ({ id, label: t(k), detail: "", icon: "terminal", run, hay: norm(both(k)), names: namesOf(k) });
    return [
      mk("host-terminal", "shell.palette.openTerminal", () => onGo("terminal", host.id, "terminal-host")),
      ...paletteDeviceActions().filter((a) => a.id !== "terminal").map((a) => mk(`host-${a.id}`, a.label, () => pickDeviceAction(onGo, a.id, host.address))),
      mk("host-copy", "device.copyIp", () => { void core?.copyText(host.address).catch(() => {}); }),
    ];
  }, [host, t, onGo, core]);

  // Cada palabra debe aparecer; primero lo que empieza con la búsqueda.
  const sections: [string, Entry[]][] = useMemo(() => {
    const words = norm(q).split(/\s+/).filter(Boolean);
    const tt = (l: [Key, Entry[]][]): [string, Entry[]][] => l.filter(([, e]) => e.length).map(([k, e]) => [t(k), e]);
    if (host) return [[t("shell.palette.hostTitle", { name: host.name }), hostActs.filter((e) => words.every((w) => score(e, w) < 9))]];
    if (!words.length) {
      const rec = recents().map((id) => mods.find((m) => m.id === id)).filter((m): m is Entry => !!m);
      return tt([["shell.palette.recent", rec], ["shell.palette.modules", mods.filter((m) => !m.id.includes("/") && !rec.includes(m))], ["shell.palette.actions", acts]]);
    }
    const rec = recents();
    const total = (e: Entry) => words.reduce((n, w) => n + score(e, w), 0);
    // Menor puntuación primero; en empate, los recientes; después el orden del manifiesto (sort es estable).
    const find = (list: Entry[]) => list.filter((e) => words.every((w) => score(e, w) < 9))
      .sort((a, b) => total(a) - total(b) || (rec.indexOf(a.id) + 1 || 99) - (rec.indexOf(b.id) + 1 || 99));
    // Los equipos llegan después y van al final para no mover lo que ya se ve.
    return tt([["shell.palette.modules", find(mods)], ["shell.palette.actions", find(acts)], ["shell.palette.hosts", hostEntries]]);
  }, [q, mods, acts, host, hostActs, hostEntries, t]);
  const flat = sections.flatMap(([, l]) => l);
  const cur = Math.min(sel, Math.max(0, flat.length - 1));
  const choose = (e?: Entry) => { if (!e) return; if (e.open) return e.open(); onClose(); e.run(); };

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (flat.length) setSel((cur + (e.key === "ArrowDown" ? 1 : -1) + flat.length) % flat.length);
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      setSel(e.key === "Home" ? 0 : Math.max(0, flat.length - 1));
    } else if (e.key === "PageDown" || e.key === "PageUp") {
      e.preventDefault();
      setSel(Math.max(0, Math.min(flat.length - 1, cur + (e.key === "PageDown" ? 8 : -8))));
    } else if (e.key === "Enter") {
      e.preventDefault();
      choose(flat[cur]);
    } else if (e.key === "Escape" || (e.key === "Backspace" && host && !q)) {
      e.preventDefault();
      if (host) { setHost(null); setQ(""); setSel(0); } else if (e.key === "Escape") onClose(); // un segundo Escape cierra
    } else if (e.key === "Tab") {
      e.preventDefault(); // el foco se queda en la búsqueda mientras la paleta está abierta
    }
  };

  // El elemento activo se mantiene a la vista en listas largas.
  useEffect(() => { document.getElementById(`${listId}-${cur}`)?.scrollIntoView?.({ block: "nearest" }); }, [cur, listId, flat.length]);

  let i = -1;
  return (
    <div className="scrim" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="palette" role="dialog" aria-modal="true" aria-label={t("shell.palette")} onKeyDown={onKey}>
        <div className="palette-input">
          <Icon name="search" />
          <input ref={input} role="combobox" aria-expanded="true" aria-controls={listId} aria-autocomplete="list"
            aria-activedescendant={flat.length ? `${listId}-${cur}` : undefined} aria-label={host ? t("shell.palette.hostTitle", { name: host.name }) : t("shell.palette.placeholder")}
            placeholder={t("shell.palette.placeholder")} value={q} spellCheck={false} autoComplete="off"
            onChange={(e) => { setQ(e.target.value); setSel(0); }} />
        </div>
        <ul className="palette-list" role="listbox" id={listId} aria-label={t("shell.palette")}>
          {sections.map(([title, list]) => (
            <li key={title} role="presentation">
              <div className="palette-group" role="presentation">{title}</div>
              <ul role="group" aria-label={title}>
                {list.map((e) => {
                  i++;
                  const n = i;
                  return (
                    <li key={e.id} id={`${listId}-${n}`} role="option" aria-selected={n === cur} className="palette-item"
                      onMouseDown={(ev) => ev.preventDefault()} onMouseMove={() => setSel(n)} onClick={() => choose(e)}>
                      <Icon name={e.icon} />{e.label}{e.detail && <small>{e.detail}</small>}{e.keys && <kbd>{e.keys}</kbd>}
                    </li>
                  );
                })}
              </ul>
            </li>
          ))}
        </ul>
        <div className="sr" aria-live="polite">{searching ? t("shell.palette.searching") : !flat.length ? t("shell.palette.empty", { q }) : q ? t(flat.length === 1 ? "shell.palette.results.one" : "shell.palette.results", { n: flat.length }) : ""}</div>
        {!flat.length && <p className="palette-empty">{t("shell.palette.empty", { q })}</p>}
        <div className="palette-foot" aria-hidden="true">
          <span><kbd>↑</kbd> <kbd>↓</kbd> {t("shell.palette.move")}</span>
          <span><kbd>↵</kbd> {t("shell.palette.open")}</span>
          {host && <span><kbd>←</kbd> {t("shell.palette.back")}</span>}
          <span><kbd>Esc</kbd> {t("shell.palette.close")}</span>
        </div>
      </div>
    </div>
  );
}
