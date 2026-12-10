// The dialog "Map colours": the colours of the topology map in one scheme,
// each with its default.
import { MAP_COLOURS, MAP_COLOUR_GROUPS, type MapColourId, type Prefs, type Scheme, mapColourDefault, mapColourValue, withMapColour, withoutMapColours } from "../theme";
import { Dialog } from "./Dialog";

/**
 * The map colours of the scheme `scheme`. A change of a colour calls
 * `onPrefs` at once. A colour equal to its default is not stored.
 */
export function MapColours(props: { prefs: Prefs; scheme: Scheme; onPrefs: (p: Prefs) => void; onClose: () => void }) {
  const { prefs: p, scheme: s } = props;
  const set = p.map?.[s] ?? {};
  const change = (id: MapColourId, value: string) => props.onPrefs(withMapColour(p, s, id, value === mapColourDefault(s, p.colours, id) ? null : value));
  return (
    <Dialog
      title="Map colours"
      label="Map colours"
      class="prefs-dialog"
      head={<span class="t-value muted">{s}</span>}
      onClose={props.onClose}
      foot={
        <button type="button" disabled={Object.keys(set).length === 0} onClick={() => props.onPrefs(withoutMapColours(p, s))}>
          Reset to default
        </button>
      }
    >
      <div class="map-colours">
        {MAP_COLOUR_GROUPS.map((g) => (
          <section class="map-colours-group" aria-label={g}>
            <h3 class="t-section">{g}</h3>
            {MAP_COLOURS.filter((m) => m.group === g).map((m) => {
              const value = mapColourValue(s, p, m.id);
              const field = `map-colour-${m.id}`;
              return (
                <div class="map-colour">
                  <label class="t-label" for={field}>
                    {m.name}
                  </label>
                  <input id={field} type="color" value={value} onInput={(e) => change(m.id, e.currentTarget.value.toLowerCase())} />
                  <span class="t-value">{value}</span>
                  {m.id in set ? (
                    <button type="button" aria-label={`Reset ${m.name} to default`} onClick={() => props.onPrefs(withMapColour(p, s, m.id, null))}>
                      Reset
                    </button>
                  ) : null}
                </div>
              );
            })}
          </section>
        ))}
      </div>
    </Dialog>
  );
}
