import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

import type { EvidenceLink } from "../api";
import { session } from "../browser-data";
import { records, scan, snapshot } from "../source/contracts";
import type { Stage } from "../stage-client";
import { type Edge, type Option, predicates, sources, stances, statuses } from "./graph";

export const picker = "h-9 w-full min-w-0 truncate rounded-md border bg-background px-2";
export function label(node: Option) {
  return `${node.label} · ${node.kind} · ${node.id.slice(0, 8)}`;
}
export function utc(time: FormDataEntryValue | null) {
  return time ? new Date(String(time)).toISOString() : null;
}
function ReviewFields({ kind, prior }: { kind: string; prior?: Edge }) {
  return (
    <>
      <div className="grid min-w-0 gap-3 md:grid-cols-2">
        <label className="grid min-w-0 gap-1">
          {kind} provenance
          <select className={picker} name="provenance" defaultValue={prior?.provenance ?? "declared"}>
            {sources.map((choice) => (
              <option key={choice}>{choice}</option>
            ))}
          </select>
        </label>
        <label className="grid min-w-0 gap-1">
          {kind} status
          <select className={picker} name="status" defaultValue={prior?.status ?? "unresolved"}>
            {statuses.map((choice) => (
              <option key={choice}>{choice}</option>
            ))}
          </select>
        </label>
      </div>
      <label htmlFor={`${kind}-reason`} className="grid gap-1">
        {kind} reason
        <Input name="reason" id={`${kind}-reason`} required maxLength={500} />
      </label>
    </>
  );
}
export function Asset({ stage, nodes }: { stage: Stage; nodes: Option[] }) {
  const [name, setName] = useState("");
  return (
    <form
      aria-label="New asset"
      className="min-w-0 space-y-3"
      onSubmit={(event) => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const aliases = String(form.get("aliases"))
          .split(",")
          .map((text) => text.trim())
          .filter(Boolean);
        stage.commit(
          "relation_asset",
          {
            label: name.trim(),
            aliases,
            observed_at: utc(form.get("observed_at")),
            freshness: form.get("freshness"),
            provenance: form.get("provenance"),
            status: form.get("status"),
            reason: String(form.get("reason")).trim(),
          },
          "Saving a separate asset…",
        );
      }}
    >
      <h4 className="font-semibold text-base">Add an asset</h4>
      <label className="grid gap-1" htmlFor="asset-label">
        Asset label
        <Input
          value={name}
          onChange={(event) => setName(event.target.value)}
          maxLength={100}
          id="asset-label"
          required
        />
      </label>
      {nodes.some((node) => node.kind === "asset" && node.label.toLowerCase() === name.trim().toLowerCase()) && (
        <p>A matching name already exists. Saving creates a separate asset.</p>
      )}
      <label className="grid gap-1" htmlFor="asset-aliases">
        Aliases
        <Input name="aliases" id="asset-aliases" placeholder="Up to eight, separated by commas" maxLength={807} />
      </label>
      <div className="grid min-w-0 gap-3 sm:grid-cols-2">
        <label className="grid min-w-0 gap-1" htmlFor="observed-at">
          Observed (local)
          <Input name="observed_at" id="observed-at" type="datetime-local" />
        </label>
        <label className="grid min-w-0 gap-1">
          Freshness
          <select name="freshness" className={picker}>
            <option>unknown</option>
            <option>current</option>
            <option>stale</option>
          </select>
        </label>
      </div>
      <ReviewFields kind="Asset" />
      <Button type="submit" disabled={!name.trim() || !!stage.busy}>
        Add asset
      </Button>
    </form>
  );
}

type PinChoice = { label: string; input: object; length?: number };
export function Pin({ stage, links }: { stage: Stage; links: EvidenceLink[] }) {
  const [choice, setChoice] = useState("0");
  const choices: PinChoice[] = [];
  for (const link of links) {
    for (const side of ["page", "member"] as const) {
      const item = link[side];
      choices.push({
        label: `Linked ${side} · ${item.original_name} · [${item.start_byte}, ${item.end_byte}) · ${link.id.slice(0, 8)}`,
        input: { kind: "link", id: link.id, side },
      });
    }
  }
  for (const { id, data, seq } of records(stage.data.items, "browser", session)) {
    if (data.text)
      choices.push({
        label: `Page #${seq} · ${data.name}`,
        input: { kind: "browser", id, sequence: 0 },
        length: data.bytes,
      });
    for (const entry of data.exchanges)
      if (entry.body_bytes)
        choices.push({
          label: `Response #${seq} · ${data.name} · exchange ${entry.sequence}`,
          input: { kind: "browser", id, sequence: entry.sequence },
          length: entry.body_bytes,
        });
  }
  for (const { id, data, seq } of records(stage.data.items, "snapshot", snapshot)) {
    for (const member of data.members)
      if (member.encoding !== "binary" && member.bytes)
        choices.push({
          label: `Member #${seq} · ${member.path}`,
          input: { kind: "member", id, member_id: member.id },
          length: member.bytes,
        });
  }
  for (const { id, data, seq } of records(stage.data.items, "scan", scan)) {
    for (const item of data.findings)
      choices.push({
        label: `Finding #${seq} · ${item.message} · ${item.id.slice(0, 8)}`,
        input: { kind: "finding", id, finding_id: item.id },
      });
  }
  const current = choices[Number(choice)];
  return (
    <form
      aria-label="Add evidence"
      className="min-w-0 space-y-3"
      onSubmit={(event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        const range = current.length
          ? { start_byte: Number(data.get("start")), end_byte: Number(data.get("end")) }
          : {};
        stage.commit("relation_anchor", { ...current.input, ...range }, "Rechecking evidence…");
      }}
    >
      <h4 className="font-semibold text-base">Pin a passage</h4>
      <p className="text-muted-foreground">
        Use a saved link, page, retained response, source member or finding. Pinned recordings must stay available for
        their citations.
      </p>
      {current ? (
        <>
          <label className="grid min-w-0 gap-1">
            Evidence to pin
            <select className={picker} value={choice} onChange={(event) => setChoice(event.target.value)}>
              {choices.map((item, index) => (
                <option value={index} key={JSON.stringify(item.input)}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>
          {current.length !== undefined && (
            <fieldset key={choice} className="grid min-w-0 gap-2 sm:grid-cols-2">
              <legend>UTF-8 bytes · up to 4,096 of {current.length}</legend>
              <label htmlFor="pin-start" className="grid min-w-0 gap-1">
                Start byte
                <Input
                  id="pin-start"
                  type="number"
                  name="start"
                  required
                  min="0"
                  max={current.length - 1}
                  defaultValue="0"
                />
              </label>
              <label htmlFor="pin-end" className="grid min-w-0 gap-1">
                End exclusive
                <Input
                  id="pin-end"
                  type="number"
                  name="end"
                  required
                  min="1"
                  max={current.length}
                  defaultValue={Math.min(current.length, 4096)}
                />
              </label>
            </fieldset>
          )}
          <Button type="submit" variant="outline" disabled={!!stage.busy}>
            Pin evidence
          </Button>
        </>
      ) : (
        <p>Save a link or admit evidence to create a citation.</p>
      )}
    </form>
  );
}

export function Selection({ stage, nodes }: { stage: Stage; nodes: Option[] }) {
  const [selected, setSelected] = useState<string[]>([]);
  return (
    <form
      aria-label="New selection"
      className="space-y-3 border-t pt-3"
      onSubmit={(event) => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        stage.commit(
          "relation_select",
          { label: String(form.get("label")).trim(), node_ids: selected },
          "Saving the selected scope…",
        );
      }}
    >
      <h4 className="font-semibold text-base">Choose the visible scope</h4>
      <label htmlFor="selection-label" className="grid gap-1">
        Selection label
        <Input id="selection-label" name="label" required maxLength={100} />
      </label>
      <Button
        type="button"
        variant="outline"
        disabled={nodes.length > 64 || !!stage.busy}
        onClick={() => setSelected(nodes.map((node) => node.id))}
      >
        Select visible items
      </Button>
      <div className="max-h-60 space-y-2 overflow-auto">
        {nodes.map((node) => (
          <label className="flex items-center gap-2" key={node.id}>
            <input
              type="checkbox"
              checked={selected.includes(node.id)}
              onChange={(event) =>
                setSelected(
                  event.target.checked ? [...selected, node.id] : selected.filter((value) => value !== node.id),
                )
              }
            />
            {label(node)}
          </label>
        ))}
      </div>
      <p className="text-muted-foreground text-xs">{selected.length} selected · 64 maximum</p>
      <Button disabled={!selected.length || selected.length > 64 || !!stage.busy} type="submit">
        Save selection
      </Button>
    </form>
  );
}

export function Declare({
  stage,
  nodes,
  selection,
  prior,
  done,
}: {
  stage: Stage;
  nodes: Option[];
  selection: string;
  prior?: Edge;
  done: () => void;
}) {
  const [source, setSource] = useState(prior?.source ?? nodes[0].id);
  const [target, setTarget] = useState(prior ? (prior.target ?? "") : (nodes[1]?.id ?? ""));
  const [refs, setRefs] = useState<string[]>(prior?.citations.map((item) => item.id) ?? []);
  const [error, setError] = useState("");
  const anchors = nodes.filter((node) => node.kind !== "asset");
  if (!anchors.length) return <p>Include at least one pinned passage in a selection to declare a relationship.</p>;
  return (
    <form
      className="min-w-0 space-y-3 border-t pt-3"
      aria-label="Relationship declaration"
      onSubmit={(event) => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const valid_from = utc(form.get("from"));
        const valid_until = utc(form.get("until"));
        if (valid_from && valid_until && valid_from >= valid_until) {
          setError("The start must precede the end.");
          return;
        }
        if (!target && form.get("status") !== "unresolved") {
          setError("Choose a target or keep the status unresolved.");
          return;
        }
        const citations = refs.map((id) => ({ id, stance: form.get(id) }));
        const payload = {
          selection_id: selection,
          source,
          target: target || null,
          predicate: prior?.predicate ?? form.get("predicate"),
          provenance: form.get("provenance"),
          status: form.get("status"),
          reason: String(form.get("reason")).trim(),
          citations,
          valid_from,
          valid_until,
          previous_id: prior?.id ?? null,
        };
        stage.commit("relation_declare", payload, "Saving relationship…", done);
      }}
    >
      <h4 className="font-semibold text-base">{prior ? "Append a review" : "Declare a relationship"}</h4>
      <div className="grid min-w-0 gap-3 lg:grid-cols-3">
        <label className="grid min-w-0 gap-1">
          Source item
          <select
            className={picker}
            value={source}
            disabled={!!prior}
            onChange={(event) => {
              setSource(event.target.value);
              if (event.target.value === target) setTarget("");
            }}
          >
            {nodes.map((item) => (
              <option key={item.id} value={item.id}>
                {label(item)}
              </option>
            ))}
          </select>
        </label>
        <label className="grid min-w-0 gap-1">
          Predicate
          <select
            className={picker}
            name="predicate"
            defaultValue={prior?.predicate ?? "related_to"}
            disabled={!!prior}
          >
            {predicates.map((value) => (
              <option key={value} value={value}>
                {value.replaceAll("_", " ")}
              </option>
            ))}
          </select>
        </label>
        <label className="grid min-w-0 gap-1">
          Target item
          <select
            className={picker}
            value={target}
            disabled={!!prior}
            onChange={(event) => setTarget(event.target.value)}
          >
            <option value="">Unresolved target</option>
            {nodes
              .filter((item) => item.id !== source)
              .map((item) => (
                <option key={item.id} value={item.id}>
                  {label(item)}
                </option>
              ))}
          </select>
        </label>
      </div>
      <fieldset className="max-h-64 min-w-0 space-y-2 overflow-y-auto">
        <legend>Citations · choose up to eight</legend>
        {anchors.map((item) => (
          <div className="flex flex-wrap items-center gap-2" key={item.id}>
            <label className="flex min-w-0 flex-1 basis-48 items-center gap-2">
              <input
                type="checkbox"
                checked={refs.includes(item.id)}
                onChange={(event) =>
                  setRefs(event.target.checked ? [...refs, item.id] : refs.filter((id) => id !== item.id))
                }
              />
              Use citation {label(item)}
            </label>
            {refs.includes(item.id) && (
              <select
                className="h-8 rounded-md border bg-background"
                aria-label={`Stance for ${label(item)}`}
                name={item.id}
                defaultValue={prior?.citations.find((ref) => ref.id === item.id)?.stance ?? "support"}
              >
                {stances.map((value) => (
                  <option key={value}>{value}</option>
                ))}
              </select>
            )}
          </div>
        ))}
      </fieldset>
      <ReviewFields kind="Relationship" prior={prior} />
      <div className="grid min-w-0 gap-3 sm:grid-cols-2">
        <label htmlFor="valid-from" className="grid min-w-0 gap-1">
          Valid from (local)
          <Input id="valid-from" type="datetime-local" name="from" />
        </label>
        <label htmlFor="valid-until" className="grid min-w-0 gap-1">
          Valid until (local)
          <Input id="valid-until" type="datetime-local" name="until" />
        </label>
      </div>
      {error && <p role="alert">{error}</p>}
      <div className="flex flex-wrap gap-2">
        <Button disabled={!refs.length || refs.length > 8 || !!stage.busy} type="submit">
          Save relationship
        </Button>
        {prior && (
          <Button type="button" variant="outline" onClick={done}>
            Cancel review
          </Button>
        )}
      </div>
    </form>
  );
}
