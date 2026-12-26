// The user of the page for the views.
import { createContext } from "preact";
import type { Me } from "../api/types";

/** Protected views are mounted only after successful discovery. */
export const UserContext = createContext<Me | null>(null);
