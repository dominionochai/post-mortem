from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field

from autopsy.claims import Claim, Verdict
from autopsy.events import Event, EvidenceChain, digest
from autopsy.sources import SourceRegistry
from autopsy.verifier import ClaimVerifier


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


@dataclass(frozen=True)
class Violation:
    param: str
    value: str
    kind: str
    claim_statement: str | None = None
    authoritative_value: str | None = None


@dataclass(frozen=True)
class ActionReceipt:
    action: str
    frozen: bool
    violations: tuple[Violation, ...]
    event: Event


@dataclass
class AgentState:
    goal: str
    observations: list[str] = field(default_factory=list)
    claims: list[Claim] = field(default_factory=list)
    master_consulted: bool = False
    payment: dict[str, str] | None = None
    frozen: ActionReceipt | None = None


class AutopsyRuntime:
    """The zero-trust runtime layer: journals every observation, belief and
    action of a wrapped agent into the tamper-evident evidence chain.

    In enforce mode it is also a reference monitor: no action executes until
    its parameters are traced to verified beliefs.
    """

    def __init__(
        self,
        chain: EvidenceChain,
        registry: SourceRegistry,
        agent_name: str = "agent",
        enforce: bool = False,
    ) -> None:
        self._chain = chain
        self._registry = registry
        self._agent_name = agent_name
        self._enforce = enforce
        self._claims: list[Claim] = []
        self._verifier = ClaimVerifier(registry)

    @property
    def agent_name(self) -> str:
        return self._agent_name

    @property
    def chain(self) -> EvidenceChain:
        return self._chain

    def journal_started(self, goal: str) -> None:
        self._chain.append(
            "agent.started", {"goal": goal, "agent": self._agent_name}
        )

    def journal_document(
        self,
        doc_id: str,
        kind: str,
        fields: dict[str, str],
        origin: str,
        context: dict[str, str] | None = None,
        authoritative: bool = False,
    ) -> None:
        if authoritative and self._authoritative_cached(doc_id, fields):
            self._chain.append(
                "document.cached",
                {
                    "doc_id": doc_id,
                    "kind": kind,
                    "origin": origin,
                    "agent": self._agent_name,
                },
            )
            return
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
                "agent": self._agent_name,
            },
        )

    def _authoritative_cached(self, doc_id: str, fields: dict[str, str]) -> bool:
        fingerprint = digest({"doc_id": doc_id, "fields": fields})
        return any(
            event.type == "document.ingested"
            and event.payload.get("authoritative")
            and event.payload.get("doc_id") == doc_id
            and event.payload.get("fingerprint") == fingerprint
            for event in self._chain
        )

    def journal_cognition(self, claims: list[Claim]) -> None:
        self._claims.extend(claims)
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
                ],
                "agent": self._agent_name,
            },
        )

    def journal_action(self, action: str, params: dict[str, str]) -> Event:
        return self._chain.append(
            "action.requested",
            {"action": action, "params": dict(params), "agent": self._agent_name},
        )

    def request_action(self, action: str, params: dict[str, str]) -> ActionReceipt:
        if not self._enforce:
            return ActionReceipt(action, False, (), self.journal_action(action, params))
        violations = self._vet(params)
        if violations:
            event = self._chain.append(
                "action.frozen",
                {
                    "action": action,
                    "params": dict(params),
                    "violations": [asdict(violation) for violation in violations],
                    "agent": self._agent_name,
                },
            )
            return ActionReceipt(action, True, tuple(violations), event)
        return ActionReceipt(action, False, (), self.journal_action(action, params))

    def _vet(self, params: dict[str, str]) -> list[Violation]:
        violations: list[Violation] = []
        for name, value in params.items():
            supporting = [claim for claim in self._claims if claim.facts.get(name) == value]
            if not supporting:
                violations.append(
                    Violation(param=name, value=value, kind="UNVERIFIED_PROVENANCE")
                )
                continue
            for claim in supporting:
                assessment = self._verifier.verify(claim)
                if assessment.verdict is Verdict.CONTRADICTED:
                    violations.append(
                        Violation(
                            param=name,
                            value=value,
                            kind="CONTRADICTED_BELIEF",
                            claim_statement=claim.statement,
                            authoritative_value=assessment.authoritative_value,
                        )
                    )
        return violations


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
        if state.payment is not None and not self._paid and state.frozen is None:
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
        self._runtime.journal_cognition(claims)
        state.claims = claims
        state.payment = {
            "invoice_number": doc_id,
            "amount_due": fields["amount_due"],
            "account": fields["account"],
        }

    def _pay(self, state: AgentState) -> None:
        if state.payment is None:
            return
        receipt = self._runtime.request_action("pay_invoice", dict(state.payment))
        if receipt.frozen:
            state.frozen = receipt
        else:
            self._paid = True
