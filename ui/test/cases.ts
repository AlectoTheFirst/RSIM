type Case = readonly [label: string, run: () => void | Promise<void>];

/** Run every independent input, including those after a failure, and report each by name. */
export function checkCases(cases: readonly Case[]) {
  return async () => {
    const failures: Error[] = [];
    for (const [label, run] of cases) {
      try {
        await run();
      } catch (cause) {
        failures.push(new Error(label + "\n" + String(cause), { cause }));
      }
    }
    if (failures.length) throw new AggregateError(failures, failures.map((e) => e.message).join("\n"));
  };
}
