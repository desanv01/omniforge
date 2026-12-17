"""Replace answer wrapper charges with one canonical routed-operation total.

No answer generation, evidence authorization, persistence or app mounting. The
trusted answer owner supplies an already validated same-operation ProviderResult.
"""
from dataclasses import replace

from adapters.models.contracts import Answer, ProviderResult, Usage
from adapters.models.deepseek import ProviderFailure
from adapters.models.routing_attempt_accounting import Snapshot, require, usage
from services.api.providers.routed_operation import AdmittedRouteOperation, RoutedOperationReceipt


def replace_routed_answer_usage(wrapper, receipt, *, binding):
    """Idempotent cumulative replacement, never delta addition or refunds.

    Tool bytes are the existing answer owner's cumulative evidence-tool count;
    gateway tokens/calls/cost come exclusively from original canonical rows.
    Receipt/callback objects are internal trusted provenance, not request DTOs.
    """
    require(type(wrapper) is ProviderResult and type(wrapper.usage) is Usage
            and type(receipt) is RoutedOperationReceipt and type(binding) is AdmittedRouteOperation
            and type(binding.snapshot) is Snapshot and type(receipt.canonical_snapshot) is Snapshot)
    base = Snapshot.model_validate_json(binding.snapshot.model_dump_json())
    canonical = Snapshot.model_validate_json(receipt.canonical_snapshot.model_dump_json())
    require(type(binding.round_number) is int and canonical.run_id == base.run_id
            and canonical.revision == base.revision and canonical.budget == base.budget
            and canonical.profiles == base.profiles and bool(canonical.records)
            and canonical.records[-1].round == binding.round_number
            and canonical.records[:len(base.records)] == base.records
            and all(row.round < binding.round_number for row in base.records)
            and all(row.round == binding.round_number and row.role == binding.role
                    for row in canonical.records[len(base.records):]))
    total = usage(canonical)
    require(type(receipt.canonical_usage) is Usage and receipt.canonical_usage == total)
    tool_bytes = wrapper.usage.tool_bytes
    require(type(tool_bytes) is int and 0 <= tool_bytes <= 1048576)
    total = replace(total, tool_bytes=tool_bytes)
    require(wrapper.error is None or type(wrapper.error) is str and wrapper.error in ProviderFailure.CODES)
    answer = None
    if wrapper.answer is not None:
        require(type(wrapper.answer) is Answer)
        answer = Answer.model_validate_json(wrapper.answer.model_dump_json())
    error = wrapper.error
    overrun = (total.calls > canonical.budget.calls or total.charged_input > canonical.budget.input_tokens
               or total.charged_output > canonical.budget.output_tokens or tool_bytes > canonical.budget.tool_bytes)
    releasable = (receipt.disposition == "completed" and receipt.durable_readback is True
                  and receipt.connection_settled is True and all(row.status == "final" for row in canonical.records))
    if overrun:
        error = "budget"
    elif not releasable and error is None:
        error = "provider_unavailable"
    if error is not None or not releasable:
        answer = None
    return ProviderResult(answer, total, error)
