// The width of the panel at the right of the content, in px.
import { SIZE } from "../theme";

const STORE_KEY = "rsim.panel-width";

/** The step of an arrow key on the panel handle. */
export const PANEL_STEP = 16;

/**
 * The width `w` in the bounds of a layout `room` px wide: from `SIZE.panel`
 * to the width that leaves `SIZE.panel` for the content.
 */
export function panelWidthOf(w: number, room: number): number {
  const max = Math.max(SIZE.panel, room - SIZE.panel - SIZE.cardGap);
  return Math.min(Math.max(Math.round(w), SIZE.panel), max);
}

export function loadPanelWidth(): number {
  try {
    const n = Number(localStorage.getItem(STORE_KEY));
    return Number.isFinite(n) && n >= SIZE.panel ? Math.round(n) : SIZE.panel;
  } catch {
    return SIZE.panel;
  }
}

export function savePanelWidth(w: number): void {
  try {
    localStorage.setItem(STORE_KEY, String(w));
  } catch {
    // The width then lasts for this page only.
  }
}
