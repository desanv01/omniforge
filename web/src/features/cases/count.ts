/** English labels with a regular plural. Counts are validated by the workbench schemas. */
export function counted(value: number, unit: string) {
  return `${value} ${unit}${value === 1 ? "" : "s"}`;
}
