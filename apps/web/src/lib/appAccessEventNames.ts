import { useEffect, useRef, useState } from "react";
import { api, loadOne } from "./api";

export type AppAccessEventNames = { appNames: ReadonlyMap<string, string>; people: ReadonlyMap<string, string> };
const NONE: AppAccessEventNames = { appNames: new Map(), people: new Map() };

/**
 * OBS-UX-1 D3: today's names for the applications and people on Application events, keyed by lowercase
 * id. Read once per organization and on refresh. A list that cannot be read leaves its map empty, and
 * the page shows the shortened id it showed before.
 */
export function useAppAccessEventNames(orgId: string | undefined, refresh: number): AppAccessEventNames {
  const [names, setNames] = useState<AppAccessEventNames>(NONE);
  const epoch = useRef(0);
  useEffect(() => {
    setNames(NONE);
    if (!orgId) return;
    const generation = ++epoch.current, path = { orgId };
    void Promise.all([
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/app-access/applications", { params: { path, query: { limit: 100 } } })),
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/members", { params: { path } })),
    ]).then(([apps, members]) => {
      if (generation !== epoch.current) return;
      setNames({
        appNames: new Map(apps.ok && Array.isArray(apps.data?.items) ? apps.data.items.filter((app) => app && typeof app.id === "string" && typeof app.draft?.name === "string" && app.draft.name.trim()).map((app) => [app.id.toLowerCase(), app.draft.name.trim()]) : []),
        people: new Map(members.ok && Array.isArray(members.data) ? members.data.filter((member) => member && typeof member.user_id === "string").map((member) => [member.user_id.toLowerCase(), (typeof member.name === "string" && member.name.trim()) || member.email]) : []),
      });
    });
    return () => { epoch.current++; };
  }, [orgId, refresh]);
  return names;
}
