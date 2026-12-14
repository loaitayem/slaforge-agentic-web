import { serveActionBridge } from "./action-bridge.mjs";
serveActionBridge().catch((error) => { document.body.textContent = `Action bridge error: ${error.message}`; });
