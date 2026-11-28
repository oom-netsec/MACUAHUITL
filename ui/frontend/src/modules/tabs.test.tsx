import { render, screen } from "@testing-library/react";
import { CoreContext, NavContext } from "../app/activity";
import { fakeCore } from "../lib/fake";
import { modules } from ".";
import { es } from "../lib/i18n/es";
import { en } from "../lib/i18n/en";

// Fuentes de las vistas, para comprobar que cada módulo con pestañas escucha su buzón «<id>-tab».
const sources = Object.values(import.meta.glob("./*/*.tsx", { query: "?raw", import: "default", eager: true })).join("\n");

describe("pestañas del manifiesto", () => {
  const withTabs = modules.filter((m) => m.tabs);
  test("hay módulos con pestañas", () => expect(withTabs.length).toBeGreaterThan(0));
  test.each(withTabs.map((m) => [m.id, m] as const))("%s: la vista escucha su buzón y las claves existen", (_id, m) => {
    expect(sources, `falta useInbox("${m.id}-tab")`).toContain(`useInbox("${m.id}-tab"`);
    for (const [, k] of m.tabs!) if (k) { expect(es).toHaveProperty(k); expect(en).toHaveProperty(k); }
  });
});

test("calc: los ids de los grupos de la vista y de calc/tabs.ts son los mismos", async () => {
  const { groups } = await import("./calc/CalcView");
  const { tabs } = await import("./calc/tabs");
  expect(groups.flatMap(([, ids]) => [...ids]).sort()).toEqual(tabs.map(([id]) => id).sort());
});

// Una entrega en «<id>-tab» cambia la pestaña visible; Calc tiene dos niveles (grupo y calculadora).
test.each([
  ["transfer-tab", "client", "Cliente", () => import("./transfer/TransferView").then((m) => m.TransferView)],
  ["calc-tab", "vlsm", "VLSM", () => import("./calc/CalcView").then((m) => m.CalcView)],
  ["visibility-tab", "gnmi", "gNMI", () => import("./visibility/VisibilityView").then((m) => m.VisibilityView)],
] as const)("%s selecciona la pestaña %s", async (channel, data, label, load) => {
  const View = await load();
  const core = fakeCore();
  render(<CoreContext.Provider value={core}><NavContext.Provider value={{ go: () => {}, inbox: { [channel]: { data, n: 1 } } }}><View core={core} /></NavContext.Provider></CoreContext.Provider>);
  expect(await screen.findByRole("tab", { name: label, selected: true })).toBeInTheDocument();
});
