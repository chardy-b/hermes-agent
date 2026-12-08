"""Plain-text ``/approve`` prompt for adapters whose ``send`` cuts long text instead of splitting it.

ntfy, Photon, LINE and plugin adapters such as DingTalk (``splits_long_messages = False``) deliver
only the first N characters of a message. The default prompt puts the command first, so on those
surfaces a long command pushed the answer instructions and the deadline past the cut. Here the
instructions come first, and a command that would still be cut is shown shortened with the prompt
marked Deny-only (a command that fits only beside Deny is shown whole, with a notice saying why only
Deny is offered): the same rule and notice the button cards use (``render_exec_approval``).
"""

from __future__ import annotations

from typing import Any

from agent.i18n import t


def approval_text_prompt(adapter: Any, chat_id: str, session_key: str, request_id: str | None, command: str,
                         description: str, prefix: str, **flags: Any) -> str:
    """The plain-text approval prompt for ``adapter``. An adapter that splits long messages gets the
    default layout; one whose send cuts text gets ``_cutting_text_prompt``, and when even that cannot
    show the whole command the request is marked Deny-only like a card that could not."""
    from gateway.platforms.base_exec_approval import send_cannot_prove_whole
    from gateway.run import _format_exec_approval_fallback
    if getattr(adapter, "splits_long_messages", True):
        text = _format_exec_approval_fallback(command, description, prefix, **flags)
        if not send_cannot_prove_whole(adapter, chat_id, text):  # a capped split drops the instructions too
            return text
    text, deny_only = _cutting_text_prompt(adapter, chat_id, command, description, prefix, **flags)
    if deny_only:
        from approval.gate import restrict_gateway_approval_card_to_deny
        restrict_gateway_approval_card_to_deny(session_key, request_id)
    return text


def _cutting_text_prompt(adapter: Any, chat_id: str, command: str, description: str, prefix: str, *,
                         allow_permanent: bool = True, allow_session: bool = True,
                         smart_denied: bool = False, explanation: dict | None = None) -> tuple[str, bool]:
    """``(prompt, deny_only)``: instructions and deadline ahead of the command, so a cut can only
    shorten the command; when the whole prompt does not fit, a shortened command and Deny alone.
    LINE has no ``MAX_MESSAGE_LENGTH``, so its 4096 default is used: conservative, never cut."""
    from gateway.platforms.base import fit_prefix
    from gateway.platforms.base_exec_approval import (
        _EA_MIN_PREVIEW, approval_timeout_seconds, code_fence, ea_explanation_parts, ea_explanation_text,
        ea_header_text, fit_fenced, ea_reason_label_text, format_approval_deadline_line)
    limit = adapter.max_message_length_for_chat(chat_id)
    measure = adapter.message_len_fn_for_chat(chat_id)
    heading = t("gateway.exec_approval.smart_deny_heading") if smart_denied else f"⚠️ **{ea_header_text()}**"
    explanation_block = ea_explanation_text(explanation)

    def fit_exp(max_units: int) -> str:
        if not explanation_block or max_units <= 0:
            return ""
        if measure(explanation_block) <= max_units:
            return explanation_block
        parts = ea_explanation_parts(explanation)
        if parts is None:
            return ""
        label, body = parts
        body_cap = max_units - measure(f"{label}: ...\n\n")
        return f"{label}: {fit_prefix(body, body_cap, measure)}\n\n" if body_cap > 0 else ""

    def prompt(choices: list[str], notice: str, shown: str, fence: str, exp_block: str = explanation_block) -> str:
        instructions = (t("gateway.exec_approval.text_choice_joiner").join(choices[:-1])
                        + t("gateway.exec_approval.text_choice_last", choice=choices[-1])) if choices[1:] else f"{choices[0]}.\n"
        return (f"{heading}\n\n{instructions}{notice}{format_approval_deadline_line(approval_timeout_seconds())}"
                f"\n\n{ea_reason_label_text()}: {description}\n{exp_block}{fence}\n{shown}\n{fence}")

    choices = [t("gateway.exec_approval.text_choice_once", prefix=prefix)]
    if not smart_denied and allow_session:
        choices.append(t("gateway.exec_approval.text_choice_session", prefix=prefix))
        if allow_permanent:
            choices.append(t("gateway.exec_approval.text_choice_always", prefix=prefix))
    choices.append(t("gateway.exec_approval.text_choice_deny", prefix=prefix))
    full_fence = code_fence(command)
    full_bare = prompt(choices, "", command, full_fence, "")
    if measure(full_bare) <= limit:
        full = prompt(choices, "", command, full_fence, fit_exp(limit - measure(full_bare)))
        return (full if measure(full) <= limit else full_bare), False
    deny = [t("gateway.exec_approval.text_choice_deny", prefix=prefix)]
    # The whole command fits beside Deny alone but not beside every choice: say so, not "shortened".
    deny_notice = t("gateway.exec_approval.text_prompt_deny_only") + "\n"
    whole_bare = prompt(deny, deny_notice, command, full_fence, "")
    if measure(whole_bare) <= limit:
        whole = prompt(deny, deny_notice, command, full_fence, fit_exp(limit - measure(whole_bare)))
        return (whole if measure(whole) <= limit else whole_bare), True
    notice = t("gateway.exec_approval.truncated_deny_only", total=len(command)) + "\n"
    # Reserve room for a readable command preview before keeping advisory explanation text, mirroring
    # render_exec_approval: a long explanation must shrink or drop rather than crowd out the command.
    exp = fit_exp(limit - measure(prompt(deny, notice, "", "```", "")) - _EA_MIN_PREVIEW - measure("..."))
    # The fence is sized from the shortened command, so it always closes within the cut; the budget stays
    # under the whole command so the "shortened" notice is never shown beside the full text.
    shown, fence = fit_fenced(command, lambda fence: fit_prefix(command, max(0, min(
        measure(command) - 1, limit - measure(prompt(deny, notice, "", fence, exp)) - measure("..."))), measure))
    return prompt(deny, notice, shown, fence, exp), True
