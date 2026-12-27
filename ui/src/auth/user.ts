// The user of the page for the views.
import { createContext } from "preact";
import type { Me } from "../api/types";

/** The signed-in user, or null on a server with no sign-in. */
export const UserContext = createContext<Me | null>(null);
