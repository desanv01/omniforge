import { useEffect, useLayoutEffect, useRef, useState } from "react";

import { ArrowLeft, ArrowRight, GitFork, Table2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { verify } from "@/features/cases/client";
import { Notice, ScrollTarget } from "@/features/cases/common";

import type { EvidenceLink } from "../api";
import type { Stage } from "../stage-client";
import {
  type Checked,
  type Edge,
  envelope,
  type Graph,
  type Option,
  type Options,
  options,
  predicates,
  type Query,
  statuses,
  validateGraph,
} from "./graph";
import { Asset, Declare, label, Pin, picker, Selection } from "./inputs";

export type RelationTarget = { selection: string; root: string };

function Endpoint({ node }: { node: Graph["nodes"][number] }) {
  return (
    <div className="min-w-0 space-y-1 border-l-2 pl-3">
      <p className="font-medium">{label(node)}</p>
      {node.kind === "asset" ? (
        <>
          <p>
            {node.provenance} · {node.status} · {node.freshness} · {node.observed_at ?? "Observation time unknown"}
          </p>
          {!!node.aliases.length && <p>Aliases · {node.aliases.join(", ")}</p>}
          <p>{node.reason}</p>
        </>
      ) : (
        <>
          <p className="font-mono text-xs">
            Bytes [{node.pin.start_byte}, {node.pin.end_byte}) · {node.pin.passage_sha256}
          </p>
          <blockquote className="max-h-52 overflow-auto whitespace-pre-wrap bg-muted/40 p-2 font-mono">
            {node.text}
          </blockquote>
        </>
      )}
    </div>
  );
}

function Result({
  value,
  stage,
  selection,
  nodes,
  inspect,
  prior,
  current,
  back,
  diagram,
  toggle,
}: {
  value: Checked;
  stage: Stage;
  selection: string;
  nodes: Option[];
  inspect: (edge: Edge) => void;
  prior?: Edge;
  current: boolean;
  back: () => void;
  diagram: boolean;
  toggle: () => void;
}) {
  const graph = value.graph;
  const node = (id: string | null) => graph.nodes.find((entry) => entry.id === id);
  const name = (id: string | null) => {
    const item = node(id);
    return item ? label(item) : "Unresolved target";
  };
  const source = prior && node(prior.source);
  const target = prior && node(prior.target);
  if (prior && source)
    return (
      <ScrollTarget>
        <section
          className="min-w-0 space-y-3"
          aria-label="Relationship detail"
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              back();
            }
          }}
        >
          <Button variant="outline" onClick={back}>
            <ArrowLeft /> Back to relationships
          </Button>
          <h4 className="font-semibold text-base">
            {prior.predicate.replaceAll("_", " ")} · Revision {prior.revision} · {prior.status}
          </h4>
          <p>{prior.reason}</p>
          <p>
            {prior.provenance} · Valid from {prior.valid_from ?? "unknown"} until {prior.valid_until ?? "unknown"}
          </p>
          <div className="grid min-w-0 gap-3 md:grid-cols-2">
            <Endpoint node={source} />
            {target ? <Endpoint node={target} /> : <p>Target unresolved.</p>}
          </div>
          <h5 className="font-semibold">Cited passages</h5>
          {prior.citations.map((citation) => {
            const item = node(citation.id);
            if (!item) return null;
            return (
              <div key={citation.id}>
                <p className="font-medium capitalize">{citation.stance}</p>
                <Endpoint node={item} />
              </div>
            );
          })}
          <p className="font-mono text-muted-foreground text-xs">Declaration {prior.id}</p>
          {!current && <p>Historical declaration · A later review supersedes this revision.</p>}
          {stage.canWrite && current && (
            <Declare stage={stage} nodes={nodes} selection={selection} prior={prior} done={back} />
          )}
        </section>
      </ScrollTarget>
    );
  return (
    <section aria-label="Verified relationships" className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold text-base">
          {graph.nodes.length} visible items · {graph.edges.length} relationships
        </h4>
        <div className="flex flex-wrap gap-1">
          <Button
            variant={!diagram ? "secondary" : "ghost"}
            aria-pressed={!diagram}
            disabled={!!stage.busy}
            onClick={() => {
              if (diagram) toggle();
            }}
          >
            <Table2 /> Table
          </Button>
          <Button
            variant={diagram ? "secondary" : "ghost"}
            aria-pressed={diagram}
            disabled={!!stage.busy}
            onClick={() => {
              if (!diagram) toggle();
            }}
          >
            <GitFork /> Diagram
          </Button>
        </div>
      </div>
      {graph.partial && <Notice>Partial view · {graph.reasons.join(", ")}</Notice>}
      {graph.edges.length === 0 && (
        <p>No relationships in this scope. Change the start item or filters to check another view.</p>
      )}
      {!!graph.edges.length && !diagram && (
        <div className="max-h-[32rem] overflow-auto rounded-md border">
          <table className="w-full text-left text-sm">
            <caption className="sr-only">Visible directional relationships and owner reviews</caption>
            <thead className="bg-muted">
              <tr>
                {["Source", "Predicate", "Target", "Status", "Review"].map((text) => (
                  <th key={text} scope="col" className="p-2">
                    {text}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y">
              {graph.edges.map((edge) => (
                <tr key={edge.id}>
                  <td className="min-w-36 p-2">{name(edge.source)}</td>
                  <td className="min-w-24 p-2">{edge.predicate.replaceAll("_", " ")}</td>
                  <td className="min-w-36 p-2">{name(edge.target)}</td>
                  <td className="min-w-24 p-2">
                    {edge.status} · v{edge.revision}
                  </td>
                  <td className="p-2">
                    <Button
                      variant="outline"
                      id={`edge-${edge.id}`}
                      disabled={!!stage.busy}
                      onClick={() => inspect(edge)}
                    >
                      Inspect relationship
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {diagram && (
        <ol className="max-h-[32rem] space-y-3 overflow-y-auto p-1">
          {graph.edges.map((edge) => (
            <li key={edge.id}>
              <button
                className="grid w-full min-w-0 items-center gap-2 rounded-lg text-left hover:bg-muted md:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]"
                type="button"
                id={`edge-${edge.id}`}
                disabled={!!stage.busy}
                onClick={() => inspect(edge)}
              >
                <span className="rounded-md border bg-muted/30 p-3">{name(edge.source)}</span>
                <span className="grid justify-items-center gap-1 px-2 text-xs">
                  {edge.predicate.replaceAll("_", " ")}
                  <ArrowRight aria-hidden className="size-5 rotate-90 md:rotate-0" />
                  {edge.status} · v{edge.revision}
                </span>
                <span className="rounded-md border bg-muted/30 p-3">{name(edge.target)}</span>
              </button>
            </li>
          ))}
        </ol>
      )}
      <details>
        <summary className="cursor-pointer">Verification digests</summary>
        <p className="font-mono text-xs">Payload SHA-256 {value.envelope.reportSha256}</p>
        <p className="font-mono text-xs">Authorization envelope SHA-256 {value.envelope.report_sha256}</p>
      </details>
    </section>
  );
}

function Projection({
  stage,
  catalog,
  nodes,
  initialRoot,
}: {
  stage: Stage;
  catalog: Options["selections"][number];
  nodes: Option[];
  initialRoot?: string;
}) {
  const selection = catalog.id;
  const [specific, setSpecific] = useState(catalog.edge_ids.at(-1) ?? "");
  const [scope, setScope] = useState<Query>({
    selection_id: selection,
    root: initialRoot ?? nodes[0].id,
    radius: 1,
    predicate: null,
    status: null,
  });
  const [value, setValue] = useState<Checked>();
  const [inspecting, setInspecting] = useState<string>();
  const [diagram, setDiagram] = useState(false);
  const focus = useRef<string | undefined>(undefined);
  const prior = value?.graph.edges.find((edge) => edge.id === inspecting);
  useLayoutEffect(() => {
    if (stage.busy || prior || !focus.current) return;
    document.getElementById(focus.current)?.focus();
    focus.current = undefined;
  }, [prior, stage.busy]);
  function change(fields: Partial<Query>) {
    setScope({ ...scope, ...fields });
    setValue(undefined);
    setInspecting(undefined);
  }
  function show(edge?: Edge, switchLayout = false, exact?: string) {
    const query = exact ? { ...scope, edge_id: exact, radius: 1, predicate: null, status: null } : scope;
    setValue(undefined);
    stage.inspect("Verifying selected evidence and both digests…", async (request, signal) => {
      const pinned = (edge || switchLayout) && value ? value.envelope : await request("relation_view", query, envelope);
      signal.throwIfAborted();
      const { reportSha256, report_sha256 } = pinned;
      const verified = await request("relation_verify", { ...query, reportSha256, report_sha256 }, envelope);
      const result = await validateGraph(pinned, verified, query, nodes);
      signal.throwIfAborted();
      verify(result.graph.edges.every((row) => catalog.edge_ids.includes(row.id)));
      setValue(result);
      setInspecting(exact ?? edge?.id);
      if (switchLayout) setDiagram(!diagram);
    });
  }
  function back() {
    if (value?.graph.query.edge_id) {
      focus.current = "inspect-declaration";
      setValue(undefined);
    } else focus.current = `edge-${inspecting}`;
    setInspecting(undefined);
  }
  return (
    <div className="min-w-0 space-y-4">
      {!prior && (
        <>
          {initialRoot === scope.root && !value && (
            <p role="status">
              The start item contains your Research passage. Choose Show relationships to verify this view.
            </p>
          )}
          <fieldset disabled={!!stage.busy} className="grid min-w-0 gap-2 md:grid-cols-2 xl:grid-cols-4">
            <label className="grid min-w-0 gap-1">
              Start item
              <select className={picker} value={scope.root} onChange={(event) => change({ root: event.target.value })}>
                {nodes.map((node) => (
                  <option value={node.id} key={node.id}>
                    {label(node)}
                  </option>
                ))}
              </select>
            </label>
            <label className="grid min-w-0 gap-1">
              Radius
              <select
                className={picker}
                value={scope.radius}
                onChange={(event) => change({ radius: Number(event.target.value) })}
              >
                {[1, 2, 3, 4].map((value) => (
                  <option key={value}>{value}</option>
                ))}
              </select>
            </label>
            <label className="grid min-w-0 gap-1">
              Filter predicate
              <select
                className={picker}
                value={scope.predicate ?? ""}
                onChange={(event) => change({ predicate: (event.target.value || null) as Query["predicate"] })}
              >
                <option value="">All predicates</option>
                {predicates.map((item) => (
                  <option key={item} value={item}>
                    {item.replaceAll("_", " ")}
                  </option>
                ))}
              </select>
            </label>
            <label className="grid min-w-0 gap-1">
              Filter status
              <select
                className={picker}
                value={scope.status ?? ""}
                onChange={(event) => change({ status: (event.target.value || null) as Query["status"] })}
              >
                <option value="">All statuses</option>
                {statuses.map((item) => (
                  <option key={item}>{item}</option>
                ))}
              </select>
            </label>
          </fieldset>
          <Button variant="outline" disabled={!!stage.busy} onClick={() => show()}>
            Show relationships
          </Button>
          {!!catalog.edge_ids.length && (
            <div className="flex min-w-0 flex-wrap items-end gap-2">
              <label className="grid min-w-0 flex-1 basis-52 gap-1">
                Declaration in this selection
                <select
                  className={picker}
                  disabled={!!stage.busy}
                  value={specific}
                  onChange={(event) => setSpecific(event.target.value)}
                >
                  {catalog.edge_ids.map((id) => (
                    <option value={id} key={id}>
                      {catalog.head_ids.includes(id) ? "Current" : "Historical"} · {id}
                    </option>
                  ))}
                </select>
              </label>
              <Button
                id="inspect-declaration"
                variant="outline"
                disabled={!!stage.busy || !specific}
                onClick={() => show(undefined, false, specific)}
              >
                Inspect declaration
              </Button>
              <p className="basis-full text-muted-foreground text-xs">
                Inspect one visible declaration even outside the current radius or filters.
              </p>
            </div>
          )}
        </>
      )}
      {value && (
        <Result
          value={value}
          nodes={nodes}
          selection={selection}
          stage={stage}
          prior={prior}
          current={!!prior && catalog.head_ids.includes(prior.id)}
          inspect={show}
          back={back}
          diagram={diagram}
          toggle={() => show(undefined, true)}
        />
      )}
      {stage.canWrite && !prior && (
        <Declare stage={stage} selection={selection} nodes={nodes} done={() => setValue(undefined)} />
      )}
    </div>
  );
}

export function Relationships({
  stage,
  links,
  relationTarget,
}: {
  stage: Stage;
  links: EvidenceLink[];
  relationTarget?: RelationTarget;
}) {
  const [catalog, setCatalog] = useState<{ version: number; data: Options }>();
  const [chosen, setChosen] = useState<string>();
  const visible = catalog?.version === stage.data.version ? catalog.data : undefined;
  useEffect(() => {
    if (visible || stage.busy) return;
    stage.inspect("Checking selected relationships…", async (request, signal) => {
      const data = await request("relation_options", {}, options);
      signal.throwIfAborted();
      verify(data.selections.every((row) => row.node_ids.every((id) => data.nodes.some((node) => node.id === id))));
      setCatalog({ version: stage.data.version, data });
    });
  }, [stage, visible]);
  if (!visible) return null;
  // A Research destination is a hint only. Never substitute the latest selection for a missing passage.
  const target = chosen ? undefined : relationTarget;
  const requested =
    target &&
    visible.selections.find(
      (row) =>
        row.id === target.selection &&
        row.node_ids.includes(target.root) &&
        visible.nodes.some((node) => node.id === target.root && node.kind !== "asset"),
    );
  const selection = target
    ? requested
    : (visible.selections.find((row) => row.id === chosen) ?? visible.selections.at(-1));
  const nodes = visible.nodes.filter((node) => selection?.node_ids.includes(node.id));
  return (
    <div key={stage.data.version} className="min-w-0 space-y-5">
      {target && !requested && (
        <Notice>
          This Research passage is no longer available in the requested selection. Check access or choose another
          selection.
        </Notice>
      )}
      {!!visible.selections.length && (
        <>
          <label className="grid min-w-0 gap-1">
            Saved selection
            <select
              className={picker}
              disabled={!!stage.busy}
              value={selection?.id ?? ""}
              onChange={(event) => {
                const id = event.target.value;
                stage.inspect("Rechecking the selected scope…", async (request, signal) => {
                  const data = await request("relation_options", {}, options);
                  signal.throwIfAborted();
                  verify(data.selections.some((item) => item.id === id));
                  setCatalog({ version: stage.data.version, data });
                  setChosen(id);
                });
              }}
            >
              {!selection && (
                <option value="" disabled>
                  Choose a selection
                </option>
              )}
              {visible.selections.map((row) => (
                <option key={row.id} value={row.id}>
                  {row.label} · {row.id.slice(0, 8)}
                </option>
              ))}
            </select>
          </label>
          {selection && !!nodes.length && (
            <Projection key={selection.id} stage={stage} catalog={selection} nodes={nodes} initialRoot={target?.root} />
          )}
        </>
      )}
      {!visible.selections.length && (
        <p>Create a selection from assets and pinned passages to review their relationships.</p>
      )}
      {stage.canWrite && (
        <>
          <div className="grid min-w-0 gap-5 border-t pt-4 lg:grid-cols-2">
            <Asset stage={stage} nodes={visible.nodes} />
            <Pin stage={stage} links={links} />
          </div>
          {!!visible.nodes.length && <Selection stage={stage} nodes={visible.nodes} />}
        </>
      )}
    </div>
  );
}
