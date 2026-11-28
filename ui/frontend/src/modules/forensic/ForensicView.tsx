import { useState } from "react";
import type { CoreAPI } from "../../lib/core";
import { Page, TabPanels, Tabs } from "../../components/Page";
import { useT } from "../../lib/i18n";
import { tabInbox, useInbox } from "../../app/activity";
import { tabs as sections } from "./tabs";
import { CrashSection } from "./CrashSection";
import { DebugSection } from "./DebugSection";
import { FlapSection } from "./FlapSection";
import { LeakSection } from "./LeakSection";
import { MsgSection } from "./MsgSection";
import { PatternsSection } from "./PatternsSection";

// Forense de logs y fallas (Fase 17): todo es de solo lectura; nunca habla con los equipos.
type Section = (typeof sections)[number][0];

export function ForensicView({ core }: { core: CoreAPI }) {
  const t = useT();
  const [sec, setSec] = useState<Section>("msg");
  useInbox("forensic-tab", tabInbox(sections, setSec));
  return (
    <Page title={t("forensic.title")} description={t("forensic.desc")}
      tabs={<Tabs label={t("forensic.sections")} value={sec} onChange={setSec} tabs={sections.map(([s, k]) => [s, t(k)])} />}>
      <TabPanels value={sec} render={(s) => {
        const P = { msg: MsgSection, crash: CrashSection, flap: FlapSection, debug: DebugSection, leak: LeakSection }[s as Exclude<Section, "patterns">];
        return s === "patterns" ? <PatternsSection core={core} active={sec === "patterns"} /> : <P core={core} />;
      }} />
    </Page>
  );
}
