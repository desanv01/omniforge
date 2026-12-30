type SwitchItem = { id: string; updated_at: string };

export function switchMatches(query: string) {
  const normalize = (value: string) => value.normalize().toLocaleLowerCase();
  const term = normalize(query.trim());
  return (label: string, id?: string) => normalize(label).includes(term) || !!id?.toLowerCase().includes(term);
}

// Switch receives one server-authorized projection, even for large libraries.
export async function readSwitchCases<T extends SwitchItem>(
  read: () => Promise<{ items: T[]; limited: boolean }>,
  active: () => boolean,
) {
  const page = await read();
  if (!active()) return;
  if (
    page.items.length > 500 ||
    (page.limited && page.items.length !== 500) ||
    new Set(page.items.map((item) => item.id)).size !== page.items.length ||
    page.items.some((item) => !Number.isFinite(Date.parse(item.updated_at)))
  ) {
    throw new Error("Invalid case snapshot");
  }
  return page;
}
