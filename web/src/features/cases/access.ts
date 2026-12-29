// Each session view owns one observer. A focus/visibility cycle may overlap a
// previous read (including the file picker returning focus before change).
export function caseAccess<T extends { session_id: string; owner_scope: string; can_write: boolean }>(ports: {
  observe: (signal: AbortSignal) => Promise<T>;
  hide: () => void;
  admit: (value: T, signal: AbortSignal, sequence: number) => void;
  show: () => void;
  deny: (error?: unknown) => void;
  interrupted?: () => void;
}) {
  let version = 0;
  let sequence = 0;
  let previous: T | undefined;
  let view: AbortController | undefined;
  let probe: AbortController | undefined;
  let closed = false;
  let suspended = true;
  let pending: Promise<void> | undefined;

  function suspend() {
    version++;
    suspended = true;
    probe?.abort();
    probe = undefined;
    pending = undefined;
    ports.hide();
  }
  function close() {
    closed = true;
    version++;
    probe?.abort();
    view?.abort();
  }
  function refresh() {
    if (closed) return;
    suspend();
    const request = new AbortController();
    probe = request;
    const ticket = version;
    pending = ports
      .observe(request.signal)
      .then((value) => {
        if (ticket !== version) return;
        if (previous && (previous.session_id !== value.session_id || previous.owner_scope !== value.owner_scope)) {
          close();
          ports.deny();
          return;
        }
        if (!previous || previous.can_write !== value.can_write) {
          view?.abort();
          view = new AbortController();
          ports.admit(value, view.signal, ++sequence);
        }
        previous = value;
        suspended = false;
        ports.show();
      })
      .catch((error: unknown) => {
        if (ticket !== version) return;
        if (previous && ports.interrupted && interruptedRead(error)) {
          // The old editor may stay mounted but neither reads nor writes can
          // imply readmission. A fresh observation must restore the grant.
          pending = undefined;
          probe?.abort();
          ports.interrupted();
          return;
        }
        close();
        ports.deny(error);
      });
    return pending;
  }
  async function permit(signal: AbortSignal) {
    while (!closed && suspended && pending && !signal.aborted) await pending;
    return !closed && !suspended && !signal.aborted && signal === view?.signal && previous?.can_write === true;
  }
  return { refresh, suspend, close, permit };
}

export function historicalDestination(search: string) {
  const cases = new URLSearchParams(search).getAll("case");
  const id = cases.length === 1 && /^[1-9]\d{0,18}$/.test(cases[0]) ? cases[0] : null;
  return "/cases/?source=historical" + (id ? `&id=${id}` : "");
}

// A successful session check alone never reauthorizes rows from an older page.
// Keep the cursor stack and form state independently of this display permit.
export function currentLibraryPage<T>(page: { accessVersion: number; data: T } | undefined, accessVersion: number) {
  return page?.accessVersion === accessVersion ? page.data : undefined;
}
export function interruptedRead(error: unknown) {
  if (error instanceof TypeError || error instanceof SyntaxError) return true;
  if (error instanceof DOMException) return error.name === "TimeoutError" || error.name === "AbortError";
  const status = error && typeof error === "object" && "status" in error ? error.status : null;
  return typeof status === "number" && (status === 408 || status === 429 || status >= 500);
}
