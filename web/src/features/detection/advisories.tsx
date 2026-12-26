import { useCallback, useEffect, useState } from "react";

import { ArrowLeft, FileInput, Search } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Notice, ScrollTarget } from "@/features/cases/common";

import { advisory, type Detail, type Filter, type Inbox, type Review, type Snapshot } from "./advisories-api";
import { selectClass } from "./editor";
import { Attachment, Choice, CitationPicker, Field, label, type ResearchProps, Time } from "./research";
import { type AdvisorySeed, type Origin, pin } from "./research-contracts";

const initial: Filter = { search: "", offset: 0, limit: 20, recent_days: null };
type Props = ResearchProps & { investigate: (seed: AdvisorySeed) => void };

function SnapshotInfo({ source }: { source: Snapshot }) {
  return (
    <details className="min-w-0 space-y-1 text-sm">
      <summary className="cursor-pointer font-medium">
        {source.kind === "kev" ? "Advisories" : "Inventory"} · v{source.revision} · {source.total} active ·{" "}
        {source.age_days} days old
      </summary>
      <p>
        {source.publisher} · {source.title} · {source.source_version}
      </p>
      <p>
        Published or observed <Time value={source.source_at} />
      </p>
      <p>
        Imported <Time value={source.retrieved_at} />
      </p>
      <p>
        {source.added} new · {source.updated} updated · {source.withdrawn} withdrawn · {source.reappeared} returned
      </p>
      <p className="font-mono text-muted-foreground text-xs">
        Attachment {source.origin.association_id} · revision {source.origin.association_revision} · SHA-256{" "}
        {source.origin.sha256}
      </p>
    </details>
  );
}

function Import({
  props,
  inbox,
  save,
}: {
  props: Props;
  inbox: Inbox;
  save: (kind: Snapshot["kind"], file: Origin) => void;
}) {
  const [kind, setKind] = useState<Snapshot["kind"]>("kev");
  const [file, setFile] = useState<Origin>();
  return (
    <details className="min-w-0 space-y-3 rounded-lg border p-3" open={!inbox.kev}>
      <summary className="cursor-pointer font-medium">Import saved JSON</summary>
      <p className="text-muted-foreground text-sm">
        First attach a saved JSON file in Evidence. Choose a CISA Known Exploited Vulnerabilities catalog or an
        inventory snapshot from this case. Nothing is fetched.
      </p>
      <div className="grid min-w-0 gap-2 @2xl:grid-cols-[12rem_minmax(0,1fr)_auto] @2xl:items-end">
        <label className="grid min-w-0 gap-1.5">
          Source
          <select
            className={selectClass}
            value={kind}
            onChange={(e) => {
              setKind(e.target.value === "kev" ? "kev" : "inventory");
              setFile(undefined);
            }}
          >
            <option value="kev">CISA KEV</option>
            <option value="inventory">Inventory</option>
          </select>
        </label>
        <Attachment
          name="Saved snapshot"
          origins={props.origins}
          selected={file}
          onChange={(o) => setFile(o ? pin(o) : undefined)}
        />
        <Button type="button" disabled={!file} onClick={() => file && save(kind, file)}>
          <FileInput />
          Import snapshot
        </Button>
      </div>
      {kind === "inventory" && (
        <details>
          <summary className="cursor-pointer text-sm">Inventory format · example</summary>
          <pre className="mt-2 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">
            {JSON.stringify(
              {
                schema_version: 1,
                revision: 1,
                captured_at: "2026-01-01T00:00:00Z",
                assertions: [
                  {
                    asset_id: "host-1",
                    vendor: "Example",
                    product: "Desk",
                    version: null,
                    basis: "observed",
                    observed_at: "2026-01-01T00:00:00Z",
                    source: "Lab file",
                  },
                ],
              },
              null,
              2,
            )}
          </pre>
        </details>
      )}
    </details>
  );
}

function OwnerReview({ props, detail, save }: { props: Props; detail: Detail; save: (r: Review) => void }) {
  const [state, setState] = useState<Review["state"]>("reviewing");
  const [priority, setPriority] = useState<Review["priority"]>(detail.item.priority ?? "normal");
  const [reason, setReason] = useState("");
  const [note, setNote] = useState("");
  const [asset, setAsset] = useState("");
  const [finding, setFinding] = useState<Origin | null>(null);
  const [link, setLink] = useState(false);
  return (
    <form
      className="space-y-3 border-t pt-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (!reason.trim() || !props.canEdit || !detail.current || detail.item.withdrawn) return;
        save({
          id: detail.item.id,
          expected_case_revision: props.item.revision,
          snapshot_id: detail.snapshot.id,
          item_digest: detail.item.digest,
          previous_id: detail.item.decision_id,
          inventory_id: detail.inventory?.id ?? null,
          state,
          priority,
          reason: reason.trim(),
          note: note.trim() || null,
          asset_id: asset || null,
          finding,
          link_case: link,
        });
      }}
    >
      <h5 className="font-semibold text-base">Record a review</h5>
      <div className="grid min-w-0 gap-3 @xl:grid-cols-2">
        <Choice
          name="Review state"
          values={["reviewing", "relevant", "needs_evidence", "dismissed"] as const}
          value={state}
          change={setState}
        />
        <Choice
          name="Local priority"
          values={["low", "normal", "high", "urgent"] as const}
          value={priority}
          change={setPriority}
        />
        <label className="grid min-w-0 gap-1.5">
          Link an asset
          <select className={selectClass} value={asset} onChange={(e) => setAsset(e.target.value)}>
            <option value="">None</option>
            {detail.hints.map((h) => (
              <option key={h.asset_id} value={h.asset_id}>
                {h.asset_id} · {label(h.status)}
              </option>
            ))}
          </select>
        </label>
        <Attachment
          name="Link a finding attachment"
          origins={props.origins}
          selected={finding}
          empty="None"
          onChange={(o) => setFinding(o ? pin(o) : null)}
        />
      </div>
      <label className="flex items-start gap-2">
        <input type="checkbox" className="mt-1" checked={link} onChange={(e) => setLink(e.target.checked)} />
        Link advisory to {props.item.title}
      </label>
      <Field name="Review reason">
        <Textarea
          aria-label="Review reason"
          maxLength={1000}
          required
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
      </Field>
      <Field name="Notes and retest plan (optional)">
        <Textarea
          aria-label="Notes and retest plan"
          maxLength={1000}
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </Field>
      <Button type="submit" disabled={!reason.trim()}>
        Save review
      </Button>
    </form>
  );
}

function AdvisoryDetail({
  props,
  detail: d,
  back,
  open,
  save,
}: {
  props: Props;
  detail: Detail;
  back: () => void;
  open: (id: string, snapshot?: string) => void;
  save: (r: Review) => void;
}) {
  const a = d.item;
  const writable = props.canEdit && d.current && !a.withdrawn;
  const reviewed = d.decisions.find((v) => v.decision_id === a.decision_id && v.item_digest === a.digest);
  return (
    <ScrollTarget>
      <article className="min-w-0 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button type="button" variant="outline" onClick={back}>
            <ArrowLeft />
            Back to inbox
          </Button>
          <label className="grid min-w-0 gap-1">
            Catalog revision
            <select className={selectClass} value={d.snapshot.id} onChange={(e) => open(a.id, e.target.value)}>
              {d.versions.map((s) => (
                <option key={s.id} value={s.id}>
                  v{s.revision} · {s.source_version}
                </option>
              ))}
            </select>
          </label>
        </div>
        {!d.current && (
          <Notice>
            Historical revision. Inventory hints are omitted.{" "}
            <Button type="button" variant="outline" onClick={() => open(a.id)}>
              Open current
            </Button>
          </Notice>
        )}
        <div>
          <p className="font-mono text-sm">
            {a.id} · revision {a.revision} · {label(a.state)}
          </p>
          <h4 className="font-semibold text-xl tracking-tight">{a.title}</h4>
          <p>
            {a.vendor} {a.product} · Severity unknown · Local priority {a.priority ?? "unset"}
          </p>
        </div>
        <SnapshotInfo source={d.snapshot} />
        {a.withdrawn ? (
          <Notice>Withdrawn from this snapshot. Earlier reviews remain in history.</Notice>
        ) : (
          <>
            <p className="whitespace-pre-wrap">{d.excerpt}</p>
            <p>
              Added {a.date_added ?? "unknown"} {a.date_disputed && "(disputed date)"} · Due {d.due_date ?? "unknown"} ·
              Ransomware use {d.ransomware ?? "unknown"}
            </p>
            <div className="rounded-lg border p-3">
              <h5 className="font-semibold">Publisher guidance</h5>
              <p className="whitespace-pre-wrap">{d.required_action || "No guidance supplied."}</p>
              <details className="mt-2">
                <summary className="cursor-pointer">Notes and references · text only</summary>
                <p className="whitespace-pre-wrap">{d.notes}</p>
                <p>{d.cwes.join(", ")}</p>
                {d.references.map((ref) => (
                  <p key={ref} className="font-mono text-xs">
                    {ref}
                  </p>
                ))}
              </details>
            </div>
          </>
        )}
        {d.current && (
          <section className="space-y-2">
            <h5 className="font-semibold text-base">Inventory hints · {d.hints.length}</h5>
            {d.inventory ? <SnapshotInfo source={d.inventory} /> : <p>No inventory imported.</p>}
            <p className="text-muted-foreground text-sm">
              Applicability is unknown. A product name alone cannot establish exposure.
            </p>
            <div className="max-h-72 divide-y overflow-auto">
              {d.hints.map((h) => (
                <details className="py-2" key={h.asset_id}>
                  <summary className="cursor-pointer font-medium">
                    {h.asset_id} · {label(h.status)} · {h.versions.length ? h.versions.join(", ") : "Version unknown"}{" "}
                    {h.stale && " · Stale"}
                  </summary>
                  {h.assertions.map((v, i) => (
                    <p className="mt-2" key={v.source + v.observed_at + i}>
                      {v.vendor ?? "Unknown vendor"} · {v.product ?? "Unknown product"} ·{" "}
                      {v.version ?? "Unknown version"} · {label(v.basis)} · {v.source} · <Time value={v.observed_at} />
                    </p>
                  ))}
                </details>
              ))}
            </div>
          </section>
        )}
        {!!d.decisions.length && (
          <section className="space-y-2 border-t pt-4">
            <h5 className="font-semibold text-base">Review history</h5>
            {d.decisions.toReversed().map((v) => (
              <details key={v.decision_id} className="space-y-1">
                <summary className="cursor-pointer font-medium">
                  v{v.revision} · {label(v.state)} · {v.priority} · <Time value={v.created_at} />
                </summary>
                <p className="whitespace-pre-wrap">{v.reason}</p>
                <p className="whitespace-pre-wrap">{v.note}</p>
                <p>
                  Asset {v.asset_id ?? "none"} · Finding {v.finding?.association_id ?? "none"} · Case link{" "}
                  {v.link_case ? "yes" : "no"}
                </p>
                <p className="font-mono text-xs">
                  Snapshot {v.snapshot_id} · Advisory SHA-256 {v.item_digest}
                </p>
              </details>
            ))}
          </section>
        )}
        {writable && reviewed && a.state !== "new" && (
          <details className="space-y-3 rounded-lg border p-3">
            <summary className="cursor-pointer font-semibold">Investigate reviewed advisory</summary>
            <p>
              Choose original bytes containing {a.id}. Verify that the passage includes the relevant record before
              starting an investigation.
            </p>
            <CitationPicker
              reader={props}
              locked={d.snapshot.origin}
              required={a.id}
              button="Use in investigation"
              accept={(citation, digest) =>
                props.investigate({ id: a.id, title: a.title, citation, digest, decision: reviewed.decision_id })
              }
            />
          </details>
        )}
        {writable && <OwnerReview props={props} detail={d} save={save} />}
      </article>
    </ScrollTarget>
  );
}

export function Advisories(props: Props) {
  const { item, work, canEdit } = props;
  const [inbox, setInbox] = useState<Inbox>();
  const [detail, setDetail] = useState<Detail>();
  const [filter, setFilter] = useState(initial);
  const [search, setSearch] = useState("");
  const [recent, setRecent] = useState("");
  const load = useCallback(
    (next: Filter) => {
      setInbox(undefined);
      setDetail(undefined);
      setFilter(next);
      work.run("Opening advisory inbox…", async (api) => {
        const page = await advisory(api, item.id).list(next);
        api.signal.throwIfAborted();
        setInbox(page);
      });
    },
    [item.id, work.run],
  );
  useEffect(() => load(initial), [load]);
  function open(id: string, snapshot?: string) {
    setDetail(undefined);
    setInbox(undefined);
    work.run("Opening advisory…", async (api) => {
      const current = await advisory(api, item.id).item(id, snapshot);
      api.signal.throwIfAborted();
      setDetail(current);
    });
  }
  function save(r: Review) {
    if (!canEdit) return;
    work.run("Saving review…", async (api) => {
      const service = advisory(api, item.id);
      await service.review(r);
      setDetail(undefined);
      const checked = await service.item(r.id);
      api.signal.throwIfAborted();
      setDetail(checked);
      work.setMessage("Review recorded.");
    });
  }
  function importFile(kind: Snapshot["kind"], file: Origin) {
    if (!inbox || !canEdit) return;
    const previous = inbox[kind]?.id ?? null;
    setInbox(undefined);
    work.run("Checking saved snapshot…", async (api) => {
      const service = advisory(api, item.id);
      const result = await service.importFile(kind, file, item.revision, previous);
      const next = await service.list(initial);
      api.signal.throwIfAborted();
      setFilter(initial);
      setSearch("");
      setRecent("");
      setInbox(next);
      work.setMessage(result.duplicate ? "Identical snapshot already imported." : "Snapshot imported.");
    });
  }
  return (
    <section aria-label="Advisories" className="min-w-0 space-y-4">
      <h3 className="font-semibold text-xl tracking-tight">Advisory inbox</h3>
      {!detail && !inbox && !work.busy && (
        <Button type="button" variant="outline" onClick={() => load(filter)}>
          Reload inbox
        </Button>
      )}
      {detail && (
        <AdvisoryDetail
          key={detail.snapshot.id + detail.item.id + detail.item.decision_id}
          props={props}
          detail={detail}
          back={() => load(filter)}
          open={open}
          save={save}
        />
      )}
      {inbox && (
        <>
          {inbox.kev && <SnapshotInfo source={inbox.kev} />}
          {inbox.inventory && <SnapshotInfo source={inbox.inventory} />}
          {canEdit && <Import props={props} inbox={inbox} save={importFile} />}
          {!inbox.kev ? (
            <p>No advisory catalog imported for this case.</p>
          ) : (
            <>
              <form
                className="flex flex-wrap items-end gap-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  load({ ...filter, search, recent_days: recent ? +recent : null, offset: 0 });
                }}
              >
                <div className="min-w-0 flex-1 basis-52">
                  <Field name="CVE, title, vendor or product">
                    <Input
                      aria-label="Search advisories"
                      type="search"
                      maxLength={128}
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                    />
                  </Field>
                </div>
                <label className="grid min-w-0 gap-1.5">
                  Added
                  <select className={selectClass} value={recent} onChange={(e) => setRecent(e.target.value)}>
                    <option value="">All dates</option>
                    {[7, 30, 90, 365].map((d) => (
                      <option key={d} value={d}>
                        Last {d} days
                      </option>
                    ))}
                  </select>
                </label>
                <Button type="submit">
                  <Search />
                  Search
                </Button>
              </form>
              <p className="text-muted-foreground text-xs">
                {inbox.total} results · Ordered by review priority and date. Date filters omit withdrawn and disputed
                entries.
              </p>
              <ul className="divide-y">
                {inbox.items.map((a) => (
                  <li key={a.id}>
                    <button
                      type="button"
                      className="grid w-full min-w-0 gap-1 rounded-lg p-3 text-left hover:bg-muted focus-visible:outline-ring"
                      onClick={() => open(a.id, inbox.kev?.id)}
                    >
                      <span className="font-mono text-xs">
                        {a.id} · {a.date_added ?? "No date"} {a.date_disputed && " · Disputed"}
                      </span>
                      <span className="font-medium text-base">{a.title}</span>
                      <span className="text-muted-foreground text-sm">
                        {a.vendor} {a.product} · {label(a.state)}
                        {a.priority && " · " + a.priority + " priority"}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
              {(filter.offset > 0 || inbox.total > filter.limit) && (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    disabled={!filter.offset}
                    onClick={() => load({ ...filter, offset: Math.max(0, filter.offset - filter.limit) })}
                  >
                    Previous
                  </Button>
                  Page {1 + filter.offset / filter.limit}
                  <Button
                    type="button"
                    variant="outline"
                    disabled={filter.offset + filter.limit >= inbox.total}
                    onClick={() => load({ ...filter, offset: filter.offset + filter.limit })}
                  >
                    Next
                  </Button>
                </div>
              )}
            </>
          )}
        </>
      )}
    </section>
  );
}
