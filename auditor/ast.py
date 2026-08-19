"""AST node definitions and tree traversal helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator


class Node:
    """Base class for all AST nodes."""


@dataclass
class Pragma(Node):
    version: str
    line: int


@dataclass
class SourceUnit(Node):
    pragma: Pragma | None
    contracts: list["ContractDef"] = field(default_factory=list)


@dataclass
class StateVar(Node):
    name: str
    type_name: str
    visibility: str | None
    constant: bool
    value: "Expr | None"
    line: int


@dataclass
class Param(Node):
    name: str | None
    type_name: str


@dataclass
class FunctionDef(Node):
    name: str | None
    params: list[Param]
    visibility: str | None
    mutability: str | None
    modifiers: list[str]
    returns: list[Param]
    body: "Block | None"
    is_constructor: bool
    line: int


@dataclass
class ModifierDef(Node):
    name: str
    params: list[Param]
    body: "Block | None"
    line: int


@dataclass
class EventDef(Node):
    name: str
    params: list[Param]
    line: int


@dataclass
class ContractDef(Node):
    name: str
    kind: str
    bases: list[str]
    state_vars: list[StateVar]
    functions: list[FunctionDef]
    modifiers: list[ModifierDef]
    events: list[EventDef]
    line: int

    def state_var_names(self) -> set[str]:
        return {var.name for var in self.state_vars}


@dataclass
class Block(Node):
    stmts: list["Stmt"] = field(default_factory=list)
    line: int = 0


@dataclass
class ExprStmt(Node):
    expr: "Expr"
    line: int


@dataclass
class VarDeclStmt(Node):
    name: str
    type_name: str | None
    value: "Expr | None"
    line: int


@dataclass
class IfStmt(Node):
    cond: "Expr"
    then: "Stmt"
    orelse: "Stmt | None"
    line: int


@dataclass
class WhileStmt(Node):
    cond: "Expr"
    body: "Stmt"
    line: int


@dataclass
class ForStmt(Node):
    init: "Stmt | None"
    cond: "Expr | None"
    update: "Expr | None"
    body: "Stmt"
    line: int


@dataclass
class ReturnStmt(Node):
    value: "Expr | None"
    line: int


@dataclass
class EmitStmt(Node):
    name: str
    args: list["Expr"]
    line: int


@dataclass
class BreakStmt(Node):
    line: int


@dataclass
class ContinueStmt(Node):
    line: int


Stmt = (
    Block
    | ExprStmt
    | VarDeclStmt
    | IfStmt
    | WhileStmt
    | ForStmt
    | ReturnStmt
    | EmitStmt
    | BreakStmt
    | ContinueStmt
)


@dataclass
class NumberLit(Node):
    value: str
    line: int


@dataclass
class StringLit(Node):
    value: str
    line: int


@dataclass
class BoolLit(Node):
    value: bool
    line: int


@dataclass
class Ident(Node):
    name: str
    line: int


@dataclass
class BinaryOp(Node):
    op: str
    left: "Expr"
    right: "Expr"
    line: int


@dataclass
class UnaryOp(Node):
    op: str
    operand: "Expr"
    line: int


@dataclass
class Assign(Node):
    target: "Expr"
    op: str
    value: "Expr"
    line: int


@dataclass
class CallExpr(Node):
    callee: "Expr"
    args: list["Expr"]
    options: list[tuple[str, "Expr"]] | None
    line: int


@dataclass
class MemberAccess(Node):
    obj: "Expr"
    member: str
    line: int


@dataclass
class IndexAccess(Node):
    base: "Expr"
    index: "Expr"
    line: int


@dataclass
class ArrayLit(Node):
    items: list["Expr"]
    line: int


Expr = (
    NumberLit
    | StringLit
    | BoolLit
    | Ident
    | BinaryOp
    | UnaryOp
    | Assign
    | CallExpr
    | MemberAccess
    | IndexAccess
    | ArrayLit
)


def iter_children(node: Node) -> Iterator[Node]:
    for field_name in getattr(type(node), "__dataclass_fields__", {}):
        value = getattr(node, field_name)
        if isinstance(value, Node):
            yield value
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, Node):
                    yield item
        elif isinstance(value, tuple):
            for item in value:
                if isinstance(item, Node):
                    yield item


def walk(node: Node) -> Iterator[Node]:
    """Depth-first traversal over a node and all its descendants."""
    yield node
    for child in iter_children(node):
        yield from walk(child)
