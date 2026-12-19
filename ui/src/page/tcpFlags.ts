import { FIELD_SCHEMA } from "../api/fields";

// TcpFlag::ALL lists the bits from FIN (least significant) to CWR.
const flags = FIELD_SCHEMA.tcp_flags.values;

export function flagNamesOf(value: number): string[] {
  return flags.filter((_, bit) => value & (1 << bit));
}

export const ANY_FLAGS = "Any flags";
const masks = Array.from({ length: 256 }, (_, i) => i);

/** A bit is optional only if toggling it preserves membership for every mask. */
export function flagText(ranges: readonly unknown[]): string {
  const values = new Set<number>();
  for (const range of ranges) {
    const [lo, hi] = Array.isArray(range) ? range : [range, range];
    for (let n = lo; n <= hi && n < 256; n++) values.add(n);
  }
  if (values.size === 256) return ANY_FLAGS;
  const exclude = values.size > 128;
  const selected = masks.filter((m) => values.has(m) !== exclude);
  if (!selected.length) return "No combinations";
  const optional = flags.reduce<number>((bits, _, i) => {
    const bit = 1 << i;
    return selected.every((m) => values.has(m ^ bit) !== exclude) ? bits | bit : bits;
  }, 0);
  const combinations = selected.filter((m) => !(m & optional)).map((m) => flagNamesOf(m).join("+").toUpperCase() || "No flags");
  const extra = optional ? ` (optional ${flagNamesOf(optional).join(", ").toUpperCase()})` : "";
  const text = combinations.join(" or ") + extra;
  return exclude ? `All except [${text}]` : text;
}
