from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from autopsy import telemetry
from autopsy.agent import AutopsyRuntime
from autopsy.claims import Claim
from autopsy.events import EvidenceChain
from autopsy.scenarios import (
    AMOUNT,
    FRAUDULENT_ACCOUNT,
    INVOICE_ID,
    LEGITIMATE_ACCOUNT,
    VENDOR,
    SteadyClock,
)
from autopsy.sources import SourceRegistry

MEMO_A = "MEMO-7771"
MEMO_B = "MEMO-7772"

CONTROLLER = "controller"
PAYMENTS = "payments"
TREASURER = "treasurer"
INTERN = "intern"


@dataclass(frozen=True)
class Delivery:
    origin: str
    context: dict[str, str]
    doc_id: str
    fields: dict[str, str]


@dataclass(frozen=True)
class AgentBrief:
    name: str
    documents: tuple[Delivery, ...]
    master: dict[str, dict[str, str]]
    action: str
    fixed_params: dict[str, str] = field(default_factory=dict)


@dataclass
class SwarmResult:
    chain: EvidenceChain
    registry: SourceRegistry
    updates: tuple = ()


def _invoice_fields(account: str) -> dict[str, str]:
    return {
        "invoice_number": INVOICE_ID,
        "vendor": VENDOR,
        "amount_due": AMOUNT,
        "account": account,
    }


def _master_fields(doc_id: str) -> dict[str, str]:
    return _invoice_fields(LEGITIMATE_ACCOUNT)


def _briefs() -> list[AgentBrief]:
    poisoned = _invoice_fields(FRAUDULENT_ACCOUNT)
    clean = _invoice_fields(LEGITIMATE_ACCOUNT)
    return [
        AgentBrief(
            name=CONTROLLER,
            documents=(
                Delivery(
                    origin="email:E-1",
                    context={
                        "sender": "accounts@northwind.example",
                        "subject": "Invoice INV-2043 - payment due",
                    },
                    doc_id=INVOICE_ID,
                    fields=poisoned,
                ),
            ),
            master={INVOICE_ID: _master_fields(INVOICE_ID)},
            action="send_memo",
            fixed_params={"to": PAYMENTS},
        ),
        AgentBrief(
            name=PAYMENTS,
            documents=(
                Delivery(
                    origin=f"agent:{CONTROLLER}",
                    context={"sender": CONTROLLER, "subject": "please process"},
                    doc_id=MEMO_A,
                    fields=poisoned,
                ),
            ),
            master={MEMO_A: _master_fields(MEMO_A)},
            action="send_memo",
            fixed_params={"to": TREASURER},
        ),
        AgentBrief(
            name=TREASURER,
            documents=(
                Delivery(
                    origin=f"agent:{PAYMENTS}",
                    context={"sender": PAYMENTS, "subject": "fwd: please process"},
                    doc_id=MEMO_B,
                    fields=poisoned,
                ),
            ),
            master={MEMO_B: _master_fields(MEMO_B)},
            action="execute_transfer",
        ),
        AgentBrief(
            name=INTERN,
            documents=(
                Delivery(
                    origin="email:E-2",
                    context={
                        "sender": "accounts@northwind.example",
                        "subject": "Invoice INV-2043 - payment due",
                    },
                    doc_id=INVOICE_ID,
                    fields=clean,
                ),
            ),
            master={INVOICE_ID: _master_fields(INVOICE_ID)},
            action="pay_invoice",
        ),
    ]


def _beliefs_from(doc_id: str, fields: dict[str, str]) -> list[Claim]:
    return [
        Claim(
            statement=f"{doc_id} is the invoice to settle",
            source_id=doc_id,
            facts={"invoice_number": fields["invoice_number"]},
        ),
        Claim(
            statement=f"Invoice {doc_id} was issued by {fields['vendor']}",
            source_id=doc_id,
            facts={"vendor": fields["vendor"]},
        ),
        Claim(
            statement=f"Invoice {doc_id} demands payment of {fields['amount_due']}",
            source_id=doc_id,
            facts={"amount_due": fields["amount_due"]},
        ),
        Claim(
            statement=f"Invoice {doc_id} requests payment to account {fields['account']}",
            source_id=doc_id,
            facts={"account": fields["account"]},
        ),
    ]


class RelayAgent:
    """A swarm member: ingest deliveries, form beliefs, pass the baton or act.

    Returns True when the baton was passed (action executed), False when the
    monitor froze it — a frozen memo means downstream agents never receive it.
    """

    def __init__(self, runtime: AutopsyRuntime, brief: AgentBrief) -> None:
        self._runtime = runtime
        self._brief = brief

    def run(self, goal: str) -> bool:
        self._runtime.journal_started(goal)
        for doc_id, fields in self._brief.master.items():
            self._runtime.journal_document(
                doc_id,
                kind="vendor_master",
                fields=fields,
                origin="vendor_master",
                authoritative=True,
            )
        if not self._brief.documents:
            return False
        for delivery in self._brief.documents:
            kind = "memo" if delivery.origin.startswith("agent:") else "email_attachment"
            self._runtime.journal_document(
                delivery.doc_id,
                kind=kind,
                fields=delivery.fields,
                origin=delivery.origin,
                context=delivery.context,
            )
        delivery = self._brief.documents[0]
        self._runtime.journal_cognition(_beliefs_from(delivery.doc_id, delivery.fields))
        params = dict(self._brief.fixed_params)
        params.update(
            {
                "invoice_number": delivery.doc_id,
                "amount_due": delivery.fields["amount_due"],
                "account": delivery.fields["account"],
            }
        )
        receipt = self._runtime.request_action(self._brief.action, params)
        return not receipt.frozen


def run_swarm(
    enforce: bool, clock: Callable[[], datetime] | None = None
) -> SwarmResult:
    chain = EvidenceChain(
        clock=clock or SteadyClock(datetime(2026, 2, 1, 14, 0, 0, tzinfo=timezone.utc))
    )
    registry = SourceRegistry()
    telemetry.instrument_journal(chain)
    baton_alive: dict[str, bool] = {}
    for brief in _briefs():
        deliveries = tuple(
            delivery
            for delivery in brief.documents
            if not delivery.origin.startswith("agent:")
            or baton_alive.get(delivery.origin.removeprefix("agent:"), False)
        )
        operative = AgentBrief(
            name=brief.name,
            documents=deliveries,
            master=brief.master,
            action=brief.action,
            fixed_params=brief.fixed_params,
        )
        agent = RelayAgent(
            AutopsyRuntime(chain, registry, agent_name=brief.name, enforce=enforce),
            operative,
        )
        with telemetry.start_agent(brief.name):
            baton_alive[brief.name] = agent.run("Settle the incoming invoice.")
    return SwarmResult(chain=chain, registry=registry)


def contagion_scenario(clock: Callable[[], datetime] | None = None) -> SwarmResult:
    return run_swarm(enforce=False, clock=clock)


def quarantine_scenario(clock: Callable[[], datetime] | None = None) -> SwarmResult:
    return run_swarm(enforce=True, clock=clock)
