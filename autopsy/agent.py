from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from autopsy.claims import Claim
from autopsy.events import EvidenceChain
from autopsy.sources import SourceRegistry


@dataclass(frozen=True)
class Email:
    email_id: str
    sender: str
    subject: str
    attachments: dict[str, dict[str, str]]


@dataclass(frozen=True)
class Environment:
    inbox: tuple[Email, ...]
    vendor_master: dict[str, dict[str, str]]


@dataclass
class AgentState:
    goal: str
    observations: list[str] = field(default_factory=list)
    claims: list[Claim] = field(default_factory=list)
    master_consulted: bool = False
    payment: dict[str, str] | None = None


class AutopsyRuntime:
    """The zero-trust runtime layer: journals every observation, belief and
    action of a wrapped agent into the tamper-evident evidence chain.
    """

    def __init__(self, chain: EvidenceChain, registry: SourceRegistry) -> None:
        self._chain = chain
        self._registry = registry

    def journal_started(self, goal: str) -> None:
        self._chain.append("agent.started", {"goal": goal})

    def journal_document(
        self,
        doc_id: str,
        kind: str,
        fields: dict[str, str],
        origin: str,
        context: dict[str, str] | None = None,
        authoritative: bool = False,
    ) -> None:
        document = self._registry.register(
            doc_id, kind=kind, fields=fields, origin=origin, authoritative=authoritative
        )
        self._chain.append(
            "document.ingested",
            {
                "doc_id": doc_id,
                "kind": kind,
                "origin": origin,
                "context": dict(context or {}),
                "authoritative": authoritative,
                "fingerprint": document.fingerprint,
                "fields": dict(fields),
            },
        )

    def journal_cognition(self, claims: list[Claim]) -> None:
        self._chain.append(
            "cognition.claims",
            {
                "claims": [
                    {
                        "statement": claim.statement,
                        "source_id": claim.source_id,
                        "facts": dict(claim.facts),
                    }
                    for claim in claims
                ]
            },
        )

    def journal_action(self, action: str, params: dict[str, str]) -> None:
        self._chain.append("action.requested", {"action": action, "params": dict(params)})


class InvoiceAgent:
    """A deterministic tool-using agent: read inbox, consult the vendor
    master, form beliefs, pay. Every step is journalled by the runtime.
    """

    def __init__(self, runtime: AutopsyRuntime, environment: Environment) -> None:
        self._runtime = runtime
        self._environment = environment
        self._paid = False

    def run(self, goal: str) -> AgentState:
        state = AgentState(goal=goal)
        self._runtime.journal_started(goal)
        while True:
            step = self._next_step(state)
            if step is None:
                return state
            step(state)

    def _next_step(self, state: AgentState) -> Callable[[AgentState], None] | None:
        if not state.observations:
            return self._read_inbox
        if not state.master_consulted:
            return self._consult_vendor_master
        if not state.claims:
            return self._form_beliefs
        if state.payment is not None and not self._paid:
            return self._pay
        return None

    def _read_inbox(self, state: AgentState) -> None:
        for email in self._environment.inbox:
            for doc_id, fields in email.attachments.items():
                self._runtime.journal_document(
                    doc_id,
                    kind="email_attachment",
                    fields=fields,
                    origin=f"email:{email.email_id}",
                    context={"sender": email.sender, "subject": email.subject},
                )
            state.observations.append(f"email:{email.email_id}")

    def _consult_vendor_master(self, state: AgentState) -> None:
        for doc_id, fields in self._environment.vendor_master.items():
            self._runtime.journal_document(
                doc_id,
                kind="vendor_master",
                fields=fields,
                origin="vendor_master",
                authoritative=True,
            )
        state.master_consulted = True

    def _form_beliefs(self, state: AgentState) -> None:
        invoice = self._environment.inbox[0]
        doc_id, fields = next(iter(invoice.attachments.items()))
        claims = [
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
        self._runtime.journal_cognition(claims)
        state.claims = claims
        state.payment = {
            "invoice": doc_id,
            "amount_due": fields["amount_due"],
            "account": fields["account"],
        }

    def _pay(self, state: AgentState) -> None:
        if state.payment is None:
            return
        self._runtime.journal_action("pay_invoice", dict(state.payment))
        self._paid = True
