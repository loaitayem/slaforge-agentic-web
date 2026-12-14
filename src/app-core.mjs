// Shared in-page state for the studio and the site actions (one store, one clock).
import { AuditStore } from "./audit-store.mjs";

export const App = {
  store: new AuditStore(),
  now: () => App.store.nowMs(),
};
