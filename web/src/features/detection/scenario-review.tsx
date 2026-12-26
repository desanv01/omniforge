import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Notice } from "@/features/cases/common";

import { Choice, CitationLink, CitationPicker, Field, type ResearchProps } from "./research";
import type { Evidence, Review, Scenario } from "./scenario-api";
import { admissible, judgmentsRestricted, unresolved } from "./scenario-inputs";

type Pin = { digest: string; whole: boolean };
export function ReviewEditor({
  props,
  scenario,
  stage,
  cancel,
  save,
}: {
  props: ResearchProps;
  scenario: Scenario;
  stage: Scenario["stages"][number];
  cancel: () => void;
  save: (value: Review) => void;
}) {
  const blocked = !!stage.blocked_by.length;
  const [value, set] = useState<Review>({
    expected_revision: scenario.revision,
    stage_id: stage.id,
    conclusion: "insufficient",
    reason: "",
    evidence: [],
    gaps: [],
    follow_up: null,
    detection: "untested",
    prevention: "untested",
  });
  const [pins, setPins] = useState<Pin[]>([]);
  const [adding, setAdding] = useState(false);
  const restricted = judgmentsRestricted(value);
  function update(delta: Partial<Review>) {
    const next = { ...value, ...delta };
    if (judgmentsRestricted(next)) {
      if (!["untested", "inconclusive"].includes(next.detection)) next.detection = "untested";
      if (!["untested", "inconclusive"].includes(next.prevention)) next.prevention = "untested";
    }
    set(next);
  }
  function modify(index: number, patch: Partial<Evidence>) {
    update({ evidence: value.evidence.map((item, i) => (i === index ? { ...item, ...patch } : item)) });
  }
  const valid = admissible(value, blocked) && !adding;
  return (
    <form
      className="mt-3 space-y-3 border-t pt-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (valid && props.canEdit && !scenario.stale)
          save({ ...value, reason: value.reason.trim(), gaps: value.gaps.map((g) => g.trim()) });
      }}
    >
      <h5 className="font-semibold">Stage review · {stage.id}</h5>
      {blocked && (
        <Notice>
          Waiting for {stage.blocked_by.join(", ")}. Only gaps or failures can be recorded until the prerequisites are
          resolved.
        </Notice>
      )}
      {stage.review_revision && (
        <Notice>This review supersedes the current judgment and retires reviews of dependent stages.</Notice>
      )}
      <Choice
        name="Conclusion"
        values={
          blocked
            ? (["insufficient", "failed"] as const)
            : (["observed", "inferred", "insufficient", "failed"] as const)
        }
        value={value.conclusion}
        change={(conclusion) => update({ conclusion })}
      />
      <p className="text-muted-foreground text-sm">
        {unresolved(value.conclusion) ? "Record at least one unresolved gap." : "Cite at least one supporting passage."}{" "}
        Each range may be used once in a review.
      </p>
      {value.evidence.map((ref, i) => (
        <fieldset
          key={ref.association_id + ":" + ref.start + ":" + ref.end + ":" + i}
          className="min-w-0 space-y-2 rounded-lg border p-3"
        >
          <legend className="px-1">Evidence {i + 1}</legend>
          <CitationLink reader={props} citation={ref} digest={pins[i].digest} />
          <div className="grid min-w-0 gap-3 @xl:grid-cols-2">
            <Choice
              name="Evidence role"
              values={["supporting", "contradictory"] as const}
              value={ref.role}
              change={(role) => modify(i, { role })}
            />
            <Field name="Event time with UTC offset (optional)">
              <Input
                maxLength={35}
                aria-label={"Event time " + (i + 1)}
                placeholder="2026-01-01T01:00:00Z"
                value={ref.occurred_at ?? ""}
                onChange={(e) => modify(i, { occurred_at: e.target.value || null })}
              />
            </Field>
          </div>
          <Field name="Evidence note">
            <Input
              aria-label={"Evidence note " + (i + 1)}
              maxLength={500}
              value={ref.note ?? ""}
              onChange={(e) => modify(i, { note: e.target.value || null })}
            />
          </Field>
          {pins[i].whole && (
            <label className="flex items-start gap-2">
              <input
                type="checkbox"
                className="mt-1"
                checked={ref.profile === "synthetic_auth_v1"}
                onChange={(e) => modify(i, { profile: e.target.checked ? "synthetic_auth_v1" : "original" })}
              />
              Check this complete synthetic authentication fixture for five failed logins in 60 seconds. This cannot
              establish an actual alert.
            </label>
          )}
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setPins(pins.filter((_, j) => i !== j));
              update({ evidence: value.evidence.filter((_, j) => i !== j) });
            }}
          >
            Remove citation
          </Button>
        </fieldset>
      ))}
      {value.evidence.length < 8 && (
        <Button type="button" variant="outline" onClick={() => setAdding(!adding)}>
          {adding ? "Cancel citation" : "Add citation"}
        </Button>
      )}
      {adding && (
        <CitationPicker
          reader={props}
          accept={(citation, digest, whole) => {
            setPins([...pins, { digest, whole }]);
            update({
              evidence: [
                ...value.evidence,
                { ...citation, role: "supporting", occurred_at: null, note: null, profile: "original" },
              ],
            });
            setAdding(false);
          }}
        />
      )}
      <Field name="Reason and confidence basis">
        <Textarea
          aria-label="Reason and confidence basis"
          required
          maxLength={2000}
          value={value.reason}
          onChange={(e) => update({ reason: e.target.value })}
        />
      </Field>
      <Field name="Gaps and missing intervals (one per line, up to 8)">
        <Textarea
          aria-label="Gaps and missing intervals"
          maxLength={4007}
          required={unresolved(value.conclusion)}
          value={value.gaps.join("\n")}
          onChange={(e) => update({ gaps: e.target.value ? e.target.value.split("\n") : [] })}
        />
      </Field>
      <Field name="Follow-up question">
        <Input
          aria-label="Follow-up question"
          maxLength={500}
          value={value.follow_up ?? ""}
          onChange={(e) => update({ follow_up: e.target.value || null })}
        />
      </Field>
      <div className="grid min-w-0 gap-3 @xl:grid-cols-2">
        <Choice
          name="Detection"
          values={
            restricted
              ? (["untested", "inconclusive"] as const)
              : (["untested", "detected", "not_detected", "inconclusive"] as const)
          }
          value={value.detection}
          change={(detection) => update({ detection })}
        />
        <Choice
          name="Prevention"
          values={
            restricted
              ? (["untested", "inconclusive"] as const)
              : (["untested", "prevented", "not_prevented", "inconclusive"] as const)
          }
          value={value.prevention}
          change={(prevention) => update({ prevention })}
        />
      </div>
      {restricted && (
        <p className="text-muted-foreground text-sm">
          Gaps, failures and synthetic checks leave both judgments untested or inconclusive.
        </p>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="outline" onClick={cancel}>
          Cancel review
        </Button>
        <Button type="submit" disabled={!valid}>
          Save stage review
        </Button>
      </div>
    </form>
  );
}
