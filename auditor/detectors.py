"""Static-analysis vulnerability detectors for the Solidity subset AST."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .ast import (
    Assign,
    BinaryOp,
    Block,
    CallExpr,
    ContractDef,
    ExprStmt,
    ForStmt,
    FunctionDef,
    Ident,
    IfStmt,
    IndexAccess,
    MemberAccess,
    NumberLit,
    ReturnStmt,
    SourceUnit,
    StateVar,
    StringLit,
    UnaryOp,
    VarDeclStmt,
    WhileStmt,
    walk,
)

EXTERNAL_MEMBERS = {"call", "send", "transfer"}
SPECIAL_ROOTS = {"msg", "tx", "block", "this", "abi", "super"}

SECRET_NAME_PATTERN = re.compile(
    r"(password|passwd|pwd|secret|private[_ ]?key|api[_ ]?key|apikey|"
    r"token|seed|mnemonic|credential)",
    re.IGNORECASE,
)
PRIVATE_KEY_PATTERN = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")

ARITHMETIC_OPERATORS = {"+", "-", "*", "+=", "-=", "*="}
AUTH_MODIFIER_PATTERN = re.compile(r"(only|owner|auth|admin|guard)", re.IGNORECASE)
AUTH_STATE_VARS = re.compile(r"(owner|admin|manager)", re.IGNORECASE)


@dataclass
class Finding:
    """A single vulnerability finding."""

    id: str
    title: str
    severity: str
    detector: str
    line: int
    snippet: str
    description: str
    recommendation: str


def _storage_target(expr, state_vars: set[str]) -> bool:
    """True when an assignment target references a state variable."""
    if isinstance(expr, Ident):
        return expr.name in state_vars
    if isinstance(expr, IndexAccess):
        return _storage_target(expr.base, state_vars)
    if isinstance(expr, MemberAccess):
        return _storage_target(expr.obj, state_vars)
    return False


def _is_external_call(expr) -> bool:
    """True for calls that hand control to an external address/contract."""
    if not isinstance(expr, CallExpr):
        return False
    callee = expr.callee
    if not isinstance(callee, MemberAccess):
        return False
    if callee.member in EXTERNAL_MEMBERS:
        return True
    root = callee
    while isinstance(root, MemberAccess):
        root = root.obj
    if isinstance(root, Ident) and root.name in SPECIAL_ROOTS:
        return False
    return True


def _contains_require_auth(func: FunctionDef) -> bool:
    """True when the function gates access on msg.sender or an owner var."""
    if func.body is None:
        return False
    for node in walk(func.body):
        if not isinstance(node, CallExpr):
            continue
        if not (isinstance(node.callee, Ident) and node.callee.name in ("require", "assert")):
            continue
        for arg in node.args:
            for sub in walk(arg):
                if isinstance(sub, MemberAccess) and isinstance(sub.obj, Ident):
                    if sub.obj.name == "msg" and sub.member == "sender":
                        return True
                if isinstance(sub, Ident) and AUTH_STATE_VARS.match(sub.name):
                    return True
    return False


def _function_events(func: FunctionDef, state_vars: set[str]):
    """Yield ('call'|'write', node) events in statement order."""
    events: list[tuple[str, object]] = []

    def visit_stmt(stmt) -> None:
        if isinstance(stmt, Block):
            for inner in stmt.stmts:
                visit_stmt(inner)
        elif isinstance(stmt, IfStmt):
            visit_expr(stmt.cond)
            visit_stmt(stmt.then)
            if stmt.orelse is not None:
                visit_stmt(stmt.orelse)
        elif isinstance(stmt, WhileStmt):
            visit_expr(stmt.cond)
            visit_stmt(stmt.body)
        elif isinstance(stmt, ForStmt):
            if stmt.init is not None:
                visit_stmt(stmt.init)
            if stmt.cond is not None:
                visit_expr(stmt.cond)
            if stmt.update is not None:
                visit_expr(stmt.update)
            visit_stmt(stmt.body)
        elif isinstance(stmt, ReturnStmt):
            if stmt.value is not None:
                visit_expr(stmt.value)
        elif isinstance(stmt, ExprStmt):
            visit_expr(stmt.expr)
        elif isinstance(stmt, VarDeclStmt):
            if stmt.value is not None:
                visit_expr(stmt.value)

    def visit_expr(expr) -> None:
        if isinstance(expr, Assign):
            if _storage_target(expr.target, state_vars):
                events.append(("write", expr))
            visit_expr(expr.value)
            return
        if _is_external_call(expr):
            events.append(("call", expr))
        if isinstance(expr, BinaryOp):
            visit_expr(expr.left)
            visit_expr(expr.right)
        elif isinstance(expr, UnaryOp):
            visit_expr(expr.operand)
        elif isinstance(expr, CallExpr):
            visit_expr(expr.callee)
            for arg in expr.args:
                visit_expr(arg)
        elif isinstance(expr, MemberAccess):
            visit_expr(expr.obj)
        elif isinstance(expr, IndexAccess):
            visit_expr(expr.base)
            visit_expr(expr.index)

    if func.body is not None:
        visit_stmt(func.body)
    return events


def _uses_storage_arithmetic(func: FunctionDef, state_vars: set[str]) -> bool:
    if func.body is None:
        return False
    for node in walk(func.body):
        operand = None
        if isinstance(node, BinaryOp) and node.op in ARITHMETIC_OPERATORS:
            operand = node
        elif (
            isinstance(node, Assign)
            and node.op in ARITHMETIC_OPERATORS
            and _storage_target(node.target, state_vars)
        ):
            operand = node
        if operand is None:
            continue
        for sub in walk(operand):
            if isinstance(sub, Ident) and sub.name in state_vars:
                return True
            if isinstance(sub, IndexAccess) and _storage_target(sub, state_vars):
                return True
    return False


def _pragma_is_checked(unit: SourceUnit) -> bool:
    """Solidity >= 0.8 has built-in checked arithmetic."""
    if unit.pragma is None:
        return False
    match = re.search(r"(\d+)\.(\d+)", unit.pragma.version)
    if not match:
        return False
    major, minor = int(match.group(1)), int(match.group(2))
    return major > 0 or minor >= 8


def _line_has_expression(lines: list[str], expr) -> str:
    index = expr.line - 1
    if 0 <= index < len(lines):
        return lines[index].strip()
    return ""


class BaseDetector:
    """Base class for vulnerability detectors."""

    name = "base"
    description = ""

    def __init__(self, source: str) -> None:
        self.source = source
        self.lines = source.splitlines()

    def detect(self, unit: SourceUnit) -> list[Finding]:
        raise NotImplementedError

    def _finding(self, title, severity, line, description, recommendation) -> Finding:
        snippet = ""
        if 0 <= line - 1 < len(self.lines):
            snippet = self.lines[line - 1].strip()
        return Finding(
            id="",
            title=title,
            severity=severity,
            detector=self.name,
            line=line,
            snippet=snippet,
            description=description,
            recommendation=recommendation,
        )


class ReentrancyDetector(BaseDetector):
    """Flags external calls that happen before a storage write (CEI violation)."""

    name = "reentrancy"
    description = "External call precedes a state write (checks-effects-interactions violation)"

    def detect(self, unit: SourceUnit) -> list[Finding]:
        findings: list[Finding] = []
        for contract in unit.contracts:
            state_vars = contract.state_var_names()
            for func in contract.functions:
                if func.body is None:
                    continue
                events = _function_events(func, state_vars)
                call_index = next(
                    (i for i, (kind, _) in enumerate(events) if kind == "call"), None
                )
                write_index = next(
                    (i for i, (kind, _) in enumerate(events) if kind == "write"), None
                )
                if (
                    call_index is not None
                    and write_index is not None
                    and call_index < write_index
                ):
                    node = events[call_index][1]
                    findings.append(
                        self._finding(
                            "Reentrancy: external call before state update",
                            "critical",
                            getattr(node, "line", func.line),
                            f"Function {func.name or '<anonymous>'} in "
                            f"{contract.name} makes an external call before "
                            "updating state, allowing a reentrant call to "
                            "exploit stale balances.",
                            "Apply checks-effects-interactions: perform all "
                            "state updates before the external call, or use "
                            "a reentrancy guard (e.g. OpenZeppelin's "
                            "ReentrancyGuard).",
                        )
                    )
        return findings


class ArithmeticDetector(BaseDetector):
    """Flags unchecked arithmetic on storage in pre-0.8 contracts."""

    name = "arithmetic"
    description = "Integer overflow/underflow risk on storage arithmetic"

    def detect(self, unit: SourceUnit) -> list[Finding]:
        if _pragma_is_checked(unit):
            return []
        findings: list[Finding] = []
        for contract in unit.contracts:
            state_vars = contract.state_var_names()
            for func in contract.functions:
                if func.body is None:
                    continue
                if not _uses_storage_arithmetic(func, state_vars):
                    continue
                findings.append(
                    self._finding(
                        "Unchecked arithmetic on storage variables",
                        "high",
                        func.line,
                        f"Function {func.name or '<anonymous>'} in "
                        f"{contract.name} performs arithmetic on storage "
                        "under a pre-0.8 pragma, which wraps on "
                        "overflow/underflow instead of reverting.",
                        "Use Solidity >= 0.8 for built-in checks, or apply "
                        "SafeMath-style checked arithmetic and validate "
                        "inputs (e.g. require(balances[user] >= amount)).",
                    )
                )
        return findings


class UncheckedSendDetector(BaseDetector):
    """Flags .send() calls whose boolean failure result is discarded."""

    name = "unchecked-send"
    description = "send() failure is not handled"

    def detect(self, unit: SourceUnit) -> list[Finding]:
        findings: list[Finding] = []
        for contract in unit.contracts:
            for func in contract.functions:
                if func.body is None:
                    continue
                for node in walk(func.body):
                    if not isinstance(node, ExprStmt):
                        continue
                    expr = node.expr
                    if (
                        isinstance(expr, CallExpr)
                        and isinstance(expr.callee, MemberAccess)
                        and expr.callee.member == "send"
                    ):
                        findings.append(
                            self._finding(
                                "Unchecked send() result",
                                "high",
                                node.line,
                                f"Function {func.name or '<anonymous>'} in "
                                f"{contract.name} discards the boolean result "
                                "of send(); if the transfer fails, execution "
                                "continues silently and the caller is not "
                                "refunded.",
                                "Check the result: "
                                "require(addr.send(amount), 'transfer failed') "
                                "or use transfer()/call{value} with "
                                "checks-effects-interactions.",
                            )
                        )
        return findings


class TxOriginDetector(BaseDetector):
    """Flags authentication that relies on tx.origin."""

    name = "tx-origin"
    description = "tx.origin used in authorization checks"

    def detect(self, unit: SourceUnit) -> list[Finding]:
        findings: list[Finding] = []
        for contract in unit.contracts:
            for func in contract.functions:
                if func.body is None:
                    continue
                for node in walk(func.body):
                    if (
                        isinstance(node, MemberAccess)
                        and isinstance(node.obj, Ident)
                        and node.obj.name == "tx"
                        and node.member == "origin"
                    ):
                        findings.append(
                            self._finding(
                                "tx.origin used for authorization",
                                "medium",
                                node.line,
                                f"Function {func.name or '<anonymous>'} in "
                                f"{contract.name} authenticates with "
                                "tx.origin; a phishing contract can call it "
                                "on behalf of the real origin.",
                                "Authenticate with msg.sender, which is the "
                                "immediate caller, never tx.origin.",
                            )
                        )
        return findings


class VisibilityDetector(BaseDetector):
    """Flags missing visibility and unguarded state-mutating functions."""

    name = "visibility"
    description = "Missing visibility or missing access control"

    def detect(self, unit: SourceUnit) -> list[Finding]:
        findings: list[Finding] = []
        for contract in unit.contracts:
            state_vars = contract.state_var_names()
            for var in contract.state_vars:
                if var.visibility is None:
                    findings.append(
                        self._finding(
                            "State variable without explicit visibility",
                            "low",
                            var.line,
                            f"State variable {contract.name}.{var.name} has "
                            "no explicit visibility; it defaults to public, "
                            "which can unintentionally expose state.",
                            "Declare an explicit visibility (private, "
                            "internal, public or external).",
                        )
                    )
            for func in contract.functions:
                if func.body is None:
                    continue
                has_write = any(
                    kind == "write" for kind, _ in _function_events(func, state_vars)
                )
                if not has_write:
                    continue
                if func.visibility is None:
                    findings.append(
                        self._finding(
                            "Function without explicit visibility",
                            "low",
                            func.line,
                            f"Function {contract.name}."
                            f"{func.name or 'constructor'} mutates storage "
                            "but has no explicit visibility (defaults to "
                            "public in legacy Solidity).",
                            "Declare external/public/private/internal "
                            "explicitly.",
                        )
                    )
                if func.visibility == "public" and not self._has_auth(func):
                    findings.append(
                        self._finding(
                            "State-mutating function without access control",
                            "medium",
                            func.line,
                            f"Function {contract.name}.{func.name} is public "
                            "and mutates storage but performs no "
                            "authorization check, so any caller can invoke "
                            "it.",
                            "Add an onlyOwner-style modifier or a "
                            "require(msg.sender == owner, ...) guard.",
                        )
                    )
        return findings

    @staticmethod
    def _has_auth(func: FunctionDef) -> bool:
        if any(AUTH_MODIFIER_PATTERN.search(mod) for mod in func.modifiers):
            return True
        return _contains_require_auth(func)


class HardcodedCredentialsDetector(BaseDetector):
    """Flags hardcoded secrets, API keys and private keys."""

    name = "hardcoded-credentials"
    description = "Hardcoded credentials or secret material"

    def detect(self, unit: SourceUnit) -> list[Finding]:
        findings: list[Finding] = []
        for contract in unit.contracts:
            for func in contract.functions:
                if func.body is None:
                    continue
                for node in walk(func.body):
                    self._check_node(node, contract.name, findings)
            for var in contract.state_vars:
                if var.value is not None:
                    self._check_binding(var.name, var.value, contract.name, findings)
        return findings

    def _check_node(self, node, contract_name: str, findings: list[Finding]) -> None:
        if isinstance(node, StringLit) and PRIVATE_KEY_PATTERN.match(node.value):
            findings.append(
                self._finding(
                    "Hardcoded private key material",
                    "critical",
                    node.line,
                    f"{contract_name} embeds what looks like a 64-hex "
                    "private key in the source.",
                    "Never store keys in contract source; use access "
                    "control and rotate material through external "
                    "infrastructure.",
                )
            )
            return
        if isinstance(node, VarDeclStmt) and node.value is not None:
            self._check_binding(node.name, node.value, contract_name, findings)
        elif isinstance(node, Assign) and isinstance(node.target, Ident):
            self._check_binding(node.target.name, node.value, contract_name, findings)

    def _check_binding(
        self, name: str, value, contract_name: str, findings: list[Finding]
    ) -> None:
        if isinstance(value, StringLit) and PRIVATE_KEY_PATTERN.match(value.value):
            findings.append(
                self._finding(
                    "Hardcoded private key material",
                    "critical",
                    value.line,
                    f"{contract_name} embeds what looks like a 64-hex "
                    "private key in the source.",
                    "Never store keys in contract source; use access "
                    "control and rotate material through external "
                    "infrastructure.",
                )
            )
            return
        if not SECRET_NAME_PATTERN.search(name):
            return
        if not isinstance(value, (StringLit, NumberLit)):
            return
        findings.append(
            self._finding(
                "Hardcoded credential in source",
                "high",
                value.line,
                f"{contract_name} assigns a literal to {name!r}; credentials "
                "in source are recoverable from the bytecode and the git "
                "history.",
                "Store secrets off-chain (e.g. via a trusted oracle or "
                "server-side keeper) and never hardcode them.",
            )
        )


ALL_DETECTORS = [
    ReentrancyDetector,
    ArithmeticDetector,
    UncheckedSendDetector,
    TxOriginDetector,
    VisibilityDetector,
    HardcodedCredentialsDetector,
]
