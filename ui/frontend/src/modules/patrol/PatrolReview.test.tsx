import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { PatrolView } from "./PatrolView";
import { fakePatrol } from "./fake";
import { fakeCore } from "../../lib/fake";
import { NavContext } from "../../app/activity";
import { ReviewView } from "../review/ReviewView";
import type { Job } from "../../lib/core";

const done: Job = { id: "j1", name: "Caso de hoy", state: "completed", kind: "patrol", finishedAt: new Date().toISOString(), outputDir: "/ev/hoy" };

test("el detalle de un trabajo terminado lleva a la revisión pre-TAC con la ruta del paquete", async () => {
  const go = vi.fn();
  const core = fakeCore({ ...fakePatrol([done]) } as never);
  render(<NavContext.Provider value={{ go, inbox: {} }}><PatrolView core={core} /></NavContext.Provider>);
  await userEvent.click(await screen.findByText("Caso de hoy"));
  await userEvent.click(await screen.findByRole("button", { name: "Revisar antes de mandar a TAC" }));
  expect(go).toHaveBeenCalledWith("review", "/ev/hoy", "review-path");
});

test("la vista de revisión arranca sola con la ruta que llega por el buzón", async () => {
  const core = fakeCore();
  render(<NavContext.Provider value={{ go: vi.fn(), inbox: { "review-path": { data: "/ev/hoy", n: 1 } } }}><ReviewView core={core} /></NavContext.Provider>);
  await act(async () => {});
  expect(core.reviewStart).toHaveBeenCalledWith("/ev/hoy", "");
});
