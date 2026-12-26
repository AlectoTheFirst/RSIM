import "./app.css";
import "./ladder/ladder.css";
import "./tables/tables.css";
import "./inventory/inventory.css";
import "./coverage/coverage.css";
import "./auth/auth.css";
import "./admin/admin.css";
import "./topology/topology.css";
import "./whatif/whatif.css";
import { render } from "preact";
import { enterPage } from "./api/session";
import { Root } from "./auth/Gate";
import { applyTheme, loadPrefs } from "./theme";

applyTheme(loadPrefs());
const initial = enterPage();
render(<Root initial={initial} />, document.getElementById("app")!);
