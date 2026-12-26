import { useState } from "react";

import { Plus, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Notice } from "@/features/cases/common";

import { ReviewHandoff } from "./advisories";
import { advisory, type Detail } from "./advisories-api";
import { selectClass } from "./editor";
import { Choice, CitationLink, CitationPicker, Field, type ResearchProps } from "./research";
import type { AdvisorySeed } from "./research-contracts";
import type { Definition, Scenario, Stage } from "./scenario-api";
import { blankStage, canDefine, needsCitation, newDefinition, removeStage } from "./scenario-inputs";

export function DefinitionEditor({
  props,
  seed,
  prior,
  cancel,
  save,
}: {
  props: ResearchProps;
  seed?: AdvisorySeed;
  prior?: Scenario;
  cancel: () => void;
  save: (v: Definition, reason: string) => void;
}) {
  const current = prior?.history.at(-1);
  const [value, set] = useState<Definition>(() => current?.definition ?? newDefinition(seed));
  const [digest, setDigest] = useState(current?.basis_sha256 ?? seed?.review.passage_sha256);
  const [latest, setLatest] = useState<Detail>();
  const [reason, setReason] = useState("");
  const retired = prior?.stale && value.advisory && value.advisory.decision_id === prior.advisory?.decision_id;
  const ready = canDefine(value) && !retired && (!prior || !!reason.trim());
  function stage(id: string, changes: Partial<Stage>) {
    set({ ...value, stages: value.stages.map((s) => (s.id === id ? { ...s, ...changes } : s)) });
  }
  function submit() {
    if (!ready || !props.canEdit) return;
    save(
      {
        ...value,
        title: value.title.trim(),
        question: value.question.trim(),
        stages: value.stages.map((s) => ({ ...s, required_fields: s.required_fields.map((f) => f.trim()) })),
      },
      reason.trim(),
    );
  }
  return (
    <form
      className="min-w-0 space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      <h4 className="font-semibold text-lg">{prior ? "Revise investigation" : "New investigation"}</h4>
      {prior && (
        <Notice>
          Saving a new definition moves previous stage reviews into history. You can still open their original
          citations.
        </Notice>
      )}
      <Field name="Title">
        <Input
          required
          maxLength={160}
          aria-label="Investigation title"
          value={value.title}
          onChange={(e) => set({ ...value, title: e.target.value })}
        />
      </Field>
      <Field name="Investigation question">
        <Textarea
          required
          maxLength={500}
          aria-label="Investigation question"
          value={value.question}
          onChange={(e) => set({ ...value, question: e.target.value })}
        />
      </Field>
      <Choice
        name="Basis"
        values={["case", "manual", "finding", "history", "asset", "advisory", "comparison"] as const}
        value={value.basis}
        change={(basis) => {
          set({
            ...value,
            basis,
            basis_citation: null,
            advisory: undefined,
            comparison_id: null,
            comparison_revision: null,
          });
          setDigest(undefined);
          setLatest(undefined);
        }}
      />
      {value.advisory && value.basis_citation ? (
        <div className="space-y-2">
          <p>
            Started from {value.advisory.id} · item v{value.advisory.item_revision} · catalog v
            {value.advisory.snapshot_revision} · review v{value.advisory.decision_revision}
          </p>
          <CitationLink reader={props} citation={value.basis_citation} digest={digest} />
          {retired && <Notice>This decision is historical. Verify a current review or choose another basis.</Notice>}
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              const id = value.advisory?.id;
              if (!id || !props.canEdit) return;
              setLatest(undefined);
              props.work.run("Checking advisory review…", async (api) => {
                const selected = await advisory(api, props.item.id).item(id);
                api.signal.throwIfAborted();
                setLatest(selected);
              });
            }}
          >
            Check current advisory
          </Button>
          {latest && latest.item.id === value.advisory.id && (
            <ReviewHandoff
              detail={latest}
              reader={props}
              accept={(next) => {
                set({ ...value, advisory: next.review, basis_citation: next.citation });
                setDigest(next.review.passage_sha256);
                setLatest(undefined);
              }}
            />
          )}
        </div>
      ) : (
        needsCitation(value.basis) && (
          <div className="space-y-3">
            {value.basis === "advisory" && (
              <Notice>
                A manual citation does not verify a review. Start from Advisories to save an exact decision.
              </Notice>
            )}
            <p className="text-muted-foreground text-sm">
              Cite an attached original for this basis. The passage is evidence of the selected record only.
            </p>
            {value.basis_citation ? (
              <>
                <CitationLink reader={props} citation={value.basis_citation} digest={digest} />
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    set({ ...value, basis_citation: null });
                    setDigest(undefined);
                  }}
                >
                  Replace citation
                </Button>
              </>
            ) : (
              <CitationPicker
                reader={props}
                accept={(c, d) => {
                  set({ ...value, basis_citation: c });
                  setDigest(d);
                }}
              />
            )}
          </div>
        )
      )}
      {value.basis === "comparison" && (
        <label className="grid min-w-0 gap-1.5">
          Saved comparison
          <select
            required
            className={selectClass}
            value={value.comparison_id ? value.comparison_id + "/" + value.comparison_revision : ""}
            onChange={(e) => {
              const c = props.overview.comparisons.find((v) => v.id + "/" + v.revision === e.target.value);
              set({ ...value, comparison_id: c?.id ?? null, comparison_revision: c?.revision ?? null });
            }}
          >
            <option value="">Select a revision</option>
            {props.overview.comparisons.map((c) => (
              <option key={c.id} value={c.id + "/" + c.revision}>
                {c.title} · v{c.revision} · {c.id.slice(0, 8)}
              </option>
            ))}
          </select>
        </label>
      )}
      <div className="grid min-w-0 gap-3 @xl:grid-cols-2">
        <Field name="Equipment (optional)">
          <Textarea
            maxLength={500}
            aria-label="Equipment"
            placeholder="Known assets and supporting evidence"
            value={value.equipment ?? ""}
            onChange={(e) => set({ ...value, equipment: e.target.value || null })}
          />
        </Field>
        <Field name="Sensors (optional)">
          <Textarea
            maxLength={500}
            aria-label="Sensors"
            placeholder="Confirmed, declared, absent or unknown"
            value={value.sensors ?? ""}
            onChange={(e) => set({ ...value, sensors: e.target.value || null })}
          />
        </Field>
      </div>
      <p className="text-muted-foreground text-sm">
        Define up to four stages. Stage text never runs a query. Dependencies must refer to earlier stages.
      </p>
      {value.stages.map((s, index) => (
        <fieldset key={s.id} className="min-w-0 space-y-3 rounded-xl border p-4">
          <legend className="px-1 font-semibold">
            Stage {index + 1} · {s.id}
          </legend>
          <Field name="Stage question">
            <Input
              required
              aria-label={s.id + " question"}
              maxLength={500}
              value={s.question}
              onChange={(e) => stage(s.id, { question: e.target.value })}
            />
          </Field>
          <Field name="Alternative explanation">
            <Input
              required
              aria-label={s.id + " alternative explanation"}
              maxLength={500}
              value={s.alternative}
              onChange={(e) => stage(s.id, { alternative: e.target.value })}
            />
          </Field>
          <div className="grid min-w-0 gap-3 @xl:grid-cols-2">
            <Field name="Expected source">
              <Input
                aria-label={s.id + " source"}
                maxLength={500}
                value={s.source ?? ""}
                onChange={(e) => stage(s.id, { source: e.target.value || null })}
              />
            </Field>
            <Field name="Data type">
              <Input
                aria-label={s.id + " data type"}
                maxLength={500}
                value={s.data_type ?? ""}
                onChange={(e) => stage(s.id, { data_type: e.target.value || null })}
              />
            </Field>
          </div>
          <Field name="Required fields (one per line, up to 16)">
            <Textarea
              aria-label={s.id + " required fields"}
              maxLength={2063}
              value={s.required_fields.join("\n")}
              onChange={(e) => stage(s.id, { required_fields: e.target.value ? e.target.value.split("\n") : [] })}
            />
          </Field>
          {index > 0 && (
            <fieldset className="space-y-1.5">
              <legend className="font-medium">Depends on</legend>
              {value.stages.slice(0, index).map((earlier) => (
                <label key={earlier.id} className="flex items-start gap-2">
                  <input
                    type="checkbox"
                    className="mt-1"
                    checked={s.depends_on.includes(earlier.id)}
                    onChange={(e) =>
                      stage(s.id, {
                        depends_on: e.target.checked
                          ? [...s.depends_on, earlier.id]
                          : s.depends_on.filter((key) => key !== earlier.id),
                      })
                    }
                  />
                  {earlier.id} · {earlier.question}
                </label>
              ))}
            </fieldset>
          )}
          {value.stages.length > 1 && (
            <Button
              type="button"
              variant="outline"
              onClick={() => set({ ...value, stages: removeStage(value.stages, s.id) })}
            >
              <X />
              Remove {s.id}
            </Button>
          )}
        </fieldset>
      ))}
      {value.stages.length < 4 && (
        <Button
          type="button"
          variant="outline"
          onClick={() => set({ ...value, stages: [...value.stages, blankStage(value.stages)] })}
        >
          <Plus />
          Add stage
        </Button>
      )}
      {prior && (
        <Field name="Revision reason">
          <Textarea
            required
            aria-label="Revision reason"
            maxLength={2000}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </Field>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="outline" onClick={cancel}>
          Cancel
        </Button>
        <Button type="submit" disabled={!ready}>
          {prior ? "Save revision" : "Save investigation"}
        </Button>
      </div>
    </form>
  );
}
