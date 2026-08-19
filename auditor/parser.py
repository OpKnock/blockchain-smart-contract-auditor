"""A recursive-descent parser for a subset of Solidity.

Parses the token stream into an AST covering pragmas, contracts,
interfaces, libraries, state variables, functions, modifiers, events and
statements/expressions used by the vulnerability detectors.
"""

from __future__ import annotations

from .ast import (
    ArrayLit,
    Assign,
    BinaryOp,
    Block,
    BoolLit,
    BreakStmt,
    CallExpr,
    ContinueStmt,
    ContractDef,
    EmitStmt,
    EventDef,
    ExprStmt,
    ForStmt,
    FunctionDef,
    Ident,
    IfStmt,
    IndexAccess,
    MemberAccess,
    ModifierDef,
    NumberLit,
    Param,
    Pragma,
    ReturnStmt,
    SourceUnit,
    StateVar,
    StringLit,
    UnaryOp,
    VarDeclStmt,
    WhileStmt,
)
from .lexer import Token, is_type_token

TYPE_KEYWORDS = {
    "address",
    "bool",
    "string",
    "mapping",
    "byte",
    "bytes",
    "uint",
    "int",
    "fixed",
    "ufixed",
}

ASSIGN_OPS = (
    "=",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "&=",
    "|=",
    "^=",
    "<<=",
    ">>=",
)

BINARY_OPS = {
    "||": 1,
    "&&": 2,
    "==": 3,
    "!=": 3,
    "<": 4,
    ">": 4,
    "<=": 4,
    ">=": 4,
    "+": 5,
    "-": 5,
    "*": 6,
    "/": 6,
    "%": 6,
    "**": 7,
    "|": 1,
    "&": 2,
    "^": 2,
    "<<": 4,
    ">>": 4,
}


class ParseError(ValueError):
    """Raised when the source cannot be parsed."""


class Parser:
    """Turn a token stream into a SourceUnit AST."""

    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.index = 0

    def parse(self) -> SourceUnit:
        pragma = None
        contracts: list[ContractDef] = []
        while not self._at("eof"):
            if self._match_keyword("pragma"):
                pragma = self._parse_pragma()
            elif self._is_contract_kind():
                contracts.append(self._parse_contract())
            elif self._match_keyword("import"):
                self._skip_until(";")
            elif self._match_keyword("using"):
                self._skip_until(";")
            elif self._match_keyword("error"):
                self._skip_until(";")
            elif self._match_keyword("type"):
                self._skip_until(";")
            elif self._match_keyword("enum") or self._match_keyword("struct"):
                self._skip_until("}")
            else:
                raise self._error(f"unexpected {self._peek().type} {self._peek().value!r}")
        return SourceUnit(pragma=pragma, contracts=contracts)

    def _parse_pragma(self) -> Pragma:
        token = self._peek()
        if not self._match_keyword("solidity"):
            raise self._error("expected 'solidity' after 'pragma'")
        version_parts: list[str] = []
        while not self._at("symbol", ";") and not self._at("eof"):
            version_parts.append(self._advance().value)
        self._expect_symbol(";")
        return Pragma(version="".join(version_parts), line=token.line)

    def _is_contract_kind(self) -> bool:
        token = self._peek()
        return token.type == "keyword" and token.value in {
            "contract",
            "interface",
            "library",
        }

    def _parse_contract(self) -> ContractDef:
        kind_token = self._advance()
        name = self._expect_type("identifier").value
        bases: list[str] = []
        if self._match_keyword("is"):
            bases.append(self._expect_type("identifier").value)
            while self._match_symbol(","):
                bases.append(self._expect_type("identifier").value)
        self._expect_symbol("{")
        state_vars: list[StateVar] = []
        functions: list[FunctionDef] = []
        modifiers: list[ModifierDef] = []
        events: list[EventDef] = []
        while not self._at("symbol", "}"):
            if self._at("eof"):
                raise self._error("unexpected end of file inside contract body")
            if self._match_keyword("function"):
                functions.append(self._parse_function(is_constructor=False))
            elif self._match_keyword("constructor"):
                functions.append(self._parse_function(is_constructor=True))
            elif self._match_keyword("modifier"):
                modifiers.append(self._parse_modifier())
            elif self._match_keyword("event"):
                events.append(self._parse_event())
            elif self._match_keyword("using"):
                self._skip_until(";")
            elif self._match_keyword("error"):
                self._skip_until(";")
            elif self._match_keyword("enum") or self._match_keyword("struct"):
                self._skip_until("}")
            elif self._match_keyword("fallback") or self._match_keyword("receive"):
                functions.append(self._parse_fallback(kind=self._last.value))
            else:
                state_vars.append(self._parse_state_var())
        self._expect_symbol("}")
        return ContractDef(
            name=name,
            kind=kind_token.value,
            bases=bases,
            state_vars=state_vars,
            functions=functions,
            modifiers=modifiers,
            events=events,
            line=kind_token.line,
        )

    def _parse_state_var(self) -> StateVar:
        start = self._peek()
        type_name = self._parse_type_name()
        visibility = None
        constant = False
        if self._at_keyword("public", "private", "internal", "external"):
            visibility = self._advance().value
        if self._match_keyword("constant"):
            constant = True
        if self._match_keyword("immutable"):
            constant = True
        name = self._expect_type("identifier").value
        value = None
        if self._match_symbol("="):
            value = self._parse_expression()
        self._expect_symbol(";")
        return StateVar(
            name=name,
            type_name=type_name,
            visibility=visibility,
            constant=constant,
            value=value,
            line=start.line,
        )

    def _parse_type_name(self) -> str:
        parts: list[str] = []
        token = self._advance()
        if token.type == "keyword" and token.value == "mapping":
            self._expect_symbol("(")
            key_type = self._parse_type_name()
            self._expect_symbol("=>")
            value_type = self._parse_type_name()
            self._expect_symbol(")")
            parts.append(f"mapping({key_type} => {value_type})")
        elif is_type_token(token):
            parts.append(token.value)
        elif token.type == "identifier":
            parts.append(token.value)
        else:
            raise self._error(f"expected type name, got {token.value!r}")
        if self._match_keyword("payable"):
            parts.append("payable")
        while self._match_keyword("memory", "storage", "calldata"):
            parts.append(self._last.value)
        while self._match_symbol("["):
            size = ""
            if not self._at("symbol", "]"):
                self._parse_expression()
                size = "..."
            self._expect_symbol("]")
            parts.append(f"[{size}]")
        return " ".join(parts)

    def _parse_function(self, is_constructor: bool = False) -> FunctionDef:
        start = self._peek()
        if is_constructor:
            name = "constructor"
        else:
            name = None
            if not self._at("symbol", "("):
                name = self._expect_type("identifier").value
        self._expect_symbol("(")
        params = self._parse_params()
        self._expect_symbol(")")
        visibility = None
        mutability = None
        modifiers: list[str] = []
        returns: list[Param] = []
        while True:
            if self._at_keyword("public", "private", "internal", "external"):
                visibility = self._advance().value
            elif self._at_keyword("payable", "view", "pure"):
                mutability = self._advance().value
            elif self._at_keyword("returns"):
                self._advance()
                self._expect_symbol("(")
                returns = self._parse_params()
                self._expect_symbol(")")
                break
            elif self._at("symbol", "{") or self._at("symbol", ";"):
                break
            elif self._at_keyword("virtual", "override"):
                self._advance()
            else:
                modifiers.append(self._expect_type("identifier").value)
        if self._match_symbol("{"):
            body = self._parse_block()
        else:
            self._expect_symbol(";")
            body = None
        return FunctionDef(
            name=name,
            params=params,
            visibility=visibility,
            mutability=mutability,
            modifiers=modifiers,
            returns=returns,
            body=body,
            is_constructor=is_constructor,
            line=start.line,
        )

    def _parse_fallback(self, kind: str) -> FunctionDef:
        start = self._peek()
        visibility = None
        mutability = None
        if self._at_keyword("external", "public", "payable"):
            token = self._advance()
            if token.value in ("external", "public"):
                visibility = token.value
            else:
                mutability = token.value
        if self._at_keyword("payable", "view", "pure"):
            mutability = self._advance().value
        self._expect_symbol("(")
        params = self._parse_params()
        self._expect_symbol(")")
        if self._match_keyword("returns"):
            self._expect_symbol("(")
            returns = self._parse_params()
            self._expect_symbol(")")
        else:
            returns = []
        if self._match_symbol("{"):
            body = self._parse_block()
        else:
            self._expect_symbol(";")
            body = None
        return FunctionDef(
            name=kind,
            params=params,
            visibility=visibility,
            mutability=mutability,
            modifiers=[],
            returns=returns,
            body=body,
            is_constructor=False,
            line=start.line,
        )

    def _parse_modifier(self) -> ModifierDef:
        start = self._peek()
        name = self._expect_type("identifier").value
        self._expect_symbol("(")
        params = self._parse_params()
        self._expect_symbol(")")
        if self._match_symbol("{"):
            body = self._parse_block()
        else:
            self._expect_symbol(";")
            body = None
        return ModifierDef(name=name, params=params, body=body, line=start.line)

    def _parse_event(self) -> EventDef:
        start = self._peek()
        name = self._expect_type("identifier").value
        self._expect_symbol("(")
        params = self._parse_params()
        self._expect_symbol(")")
        if self._match_keyword("anonymous"):
            pass
        self._expect_symbol(";")
        return EventDef(name=name, params=params, line=start.line)

    def _parse_params(self) -> list[Param]:
        params: list[Param] = []
        while not self._at("symbol", ")"):
            type_name = self._parse_type_name()
            name = None
            if self._match_keyword("indexed"):
                pass
            if self._at_type("identifier"):
                name = self._advance().value
            params.append(Param(name=name, type_name=type_name))
            if not self._match_symbol(","):
                break
        return params

    def _parse_block(self) -> Block:
        start = self._last if hasattr(self, "_last") else self._peek()
        stmts: list = []
        while not self._at("symbol", "}"):
            if self._at("eof"):
                raise self._error("unexpected end of file inside block")
            stmts.append(self._parse_statement())
        self._expect_symbol("}")
        return Block(stmts=stmts, line=start.line)

    def _parse_statement(self):
        token = self._peek()
        if self._at("symbol", "{"):
            self._advance()
            return self._parse_block()
        if self._match_keyword("if"):
            return self._parse_if()
        if self._match_keyword("while"):
            return self._parse_while()
        if self._match_keyword("for"):
            return self._parse_for()
        if self._match_keyword("return"):
            line = self._last.line
            if self._match_symbol(";"):
                return ReturnStmt(value=None, line=line)
            value = self._parse_expression()
            self._expect_symbol(";")
            return ReturnStmt(value=value, line=line)
        if self._match_keyword("emit"):
            line = self._last.line
            name = self._expect_type("identifier").value
            self._expect_symbol("(")
            args = self._parse_call_args()
            self._expect_symbol(")")
            self._expect_symbol(";")
            return EmitStmt(name=name, args=args, line=line)
        if self._match_keyword("break"):
            self._expect_symbol(";")
            return BreakStmt(line=self._last.line)
        if self._match_keyword("continue"):
            self._expect_symbol(";")
            return ContinueStmt(line=self._last.line)
        if self._match_keyword("unchecked"):
            return self._parse_block()
        if self._starts_with_type():
            return self._parse_var_decl_stmt()
        expr = self._parse_expression()
        if isinstance(expr, Assign):
            self._expect_symbol(";")
            return ExprStmt(expr=expr, line=expr.line)
        self._expect_symbol(";")
        return ExprStmt(expr=expr, line=expr.line)

    def _parse_if(self) -> IfStmt:
        line = self._last.line
        self._expect_symbol("(")
        cond = self._parse_expression()
        self._expect_symbol(")")
        then = self._parse_statement()
        orelse = None
        if self._match_keyword("else"):
            orelse = self._parse_statement()
        return IfStmt(cond=cond, then=then, orelse=orelse, line=line)

    def _parse_while(self) -> WhileStmt:
        line = self._last.line
        self._expect_symbol("(")
        cond = self._parse_expression()
        self._expect_symbol(")")
        body = self._parse_statement()
        return WhileStmt(cond=cond, body=body, line=line)

    def _parse_for(self) -> ForStmt:
        line = self._last.line
        self._expect_symbol("(")
        init = None
        if not self._at("symbol", ";"):
            init = self._parse_statement()
        else:
            self._expect_symbol(";")
        cond = None
        if not self._at("symbol", ";"):
            cond = self._parse_expression()
        self._expect_symbol(";")
        update = None
        if not self._at("symbol", ")"):
            update = self._parse_expression()
        self._expect_symbol(")")
        body = self._parse_statement()
        return ForStmt(init=init, cond=cond, update=update, body=body, line=line)

    def _starts_with_type(self) -> bool:
        token = self._peek()
        if token.type == "keyword" and is_type_token(token):
            return True
        if (
            token.type == "identifier"
            and self._peek(1).type == "identifier"
            and not self._at_symbol_after(1, "(")
        ):
            return True
        return False

    def _at_symbol_after(self, offset: int, symbol: str) -> bool:
        return self.tokens[self.index + offset].type == "symbol" and (
            self.tokens[self.index + offset].value == symbol
        )

    def _parse_var_decl_stmt(self) -> VarDeclStmt:
        token = self._peek()
        type_name = self._parse_type_name()
        if not self._at_type("identifier"):
            raise self._error(f"expected variable name, got {self._peek().value!r}")
        name = self._advance().value
        value = None
        if self._match_symbol("="):
            value = self._parse_expression()
        self._expect_symbol(";")
        return VarDeclStmt(name=name, type_name=type_name, value=value, line=token.line)

    def _parse_expression(self):
        left = self._parse_or()
        if self._at("symbol") and self._peek().value in ASSIGN_OPS and isinstance(
            left, (Ident, MemberAccess, IndexAccess)
        ):
            op = self._advance().value
            value = self._parse_expression()
            return Assign(target=left, op=op, value=value, line=left.line)
        return left

    def _parse_or(self):
        node = self._parse_and()
        while self._match_symbol("||"):
            op = self._last
            right = self._parse_and()
            node = BinaryOp(op="||", left=node, right=right, line=op.line)
        return node

    def _parse_and(self):
        node = self._parse_equality()
        while self._match_symbol("&&"):
            op = self._last
            right = self._parse_equality()
            node = BinaryOp(op="&&", left=node, right=right, line=op.line)
        return node

    def _parse_equality(self):
        node = self._parse_relational()
        while self._match_symbol("==", "!="):
            op = self._last
            right = self._parse_relational()
            node = BinaryOp(op=op.value, left=node, right=right, line=op.line)
        return node

    def _parse_relational(self):
        node = self._parse_additive()
        while self._match_symbol("<", ">", "<=", ">=", "<<", ">>"):
            op = self._last
            right = self._parse_additive()
            node = BinaryOp(op=op.value, left=node, right=right, line=op.line)
        return node

    def _parse_additive(self):
        node = self._parse_multiplicative()
        while self._match_symbol("+", "-"):
            op = self._last
            right = self._parse_multiplicative()
            node = BinaryOp(op=op.value, left=node, right=right, line=op.line)
        return node

    def _parse_multiplicative(self):
        node = self._parse_unary()
        while self._match_symbol("*", "/", "%"):
            op = self._last
            right = self._parse_unary()
            node = BinaryOp(op=op.value, left=node, right=right, line=op.line)
        return node

    def _parse_unary(self):
        if self._match_symbol("!", "-", "~", "++", "--"):
            op = self._last
            return UnaryOp(op=op.value, operand=self._parse_unary(), line=op.line)
        return self._parse_postfix()

    def _parse_postfix(self):
        node = self._parse_primary()
        while True:
            if self._match_symbol("."):
                member = self._expect_type("identifier").value
                node = MemberAccess(obj=node, member=member, line=self._last.line)
            elif self._match_symbol("["):
                index = self._parse_expression()
                self._expect_symbol("]")
                node = IndexAccess(base=node, index=index, line=self._last.line)
            elif self._match_symbol("("):
                args = self._parse_call_args()
                self._expect_symbol(")")
                node = CallExpr(callee=node, args=args, options=None, line=self._last.line)
            elif self._match_symbol("{"):
                options: list[tuple[str, object]] = []
                while not self._at("symbol", "}"):
                    key = self._expect_type("identifier").value
                    self._expect_symbol(":")
                    value = self._parse_expression()
                    options.append((key, value))
                    if not self._match_symbol(","):
                        break
                self._expect_symbol("}")
                if self._match_symbol("("):
                    args = self._parse_call_args()
                    self._expect_symbol(")")
                    node = CallExpr(callee=node, args=args, options=options, line=self._last.line)
                else:
                    node = CallExpr(callee=node, args=[], options=options, line=self._last.line)
            elif self._match_symbol("++", "--"):
                op = self._last
                node = UnaryOp(op=op.value, operand=node, line=op.line)
            else:
                return node

    def _parse_call_args(self) -> list:
        args = []
        while not self._at("symbol", ")"):
            args.append(self._parse_expression())
            if not self._match_symbol(","):
                break
        return args

    def _parse_primary(self):
        token = self._advance()
        if token.type == "number":
            return NumberLit(value=token.value, line=token.line)
        if token.type == "string":
            return StringLit(value=token.value, line=token.line)
        if token.type == "keyword":
            if token.value == "true":
                return BoolLit(value=True, line=token.line)
            if token.value == "false":
                return BoolLit(value=False, line=token.line)
            if token.value in ("new", "delete"):
                operand = self._parse_postfix()
                return UnaryOp(op=token.value, operand=operand, line=token.line)
            if token.value == "require":
                args = []
                self._expect_symbol("(")
                args = self._parse_call_args()
                self._expect_symbol(")")
                return CallExpr(
                    callee=Ident(name="require", line=token.line),
                    args=args,
                    options=None,
                    line=token.line,
                )
            if token.value == "revert":
                self._expect_symbol("(")
                args = self._parse_call_args()
                self._expect_symbol(")")
                return CallExpr(
                    callee=Ident(name="revert", line=token.line),
                    args=args,
                    options=None,
                    line=token.line,
                )
            if self._at("symbol", "("):
                self._expect_symbol("(")
                args = self._parse_call_args()
                self._expect_symbol(")")
                return CallExpr(
                    callee=Ident(name=token.value, line=token.line),
                    args=args,
                    options=None,
                    line=token.line,
                )
        if token.type == "identifier":
            return Ident(name=token.value, line=token.line)
        if token.type == "symbol" and token.value == "(":
            inner = self._parse_expression()
            self._expect_symbol(")")
            return inner
        if token.type == "symbol" and token.value == "[":
            items = []
            while not self._at("symbol", "]"):
                items.append(self._parse_expression())
                if not self._match_symbol(","):
                    break
            self._expect_symbol("]")
            return ArrayLit(items=items, line=token.line)
        raise self._error(f"unexpected token {token.value!r} in expression")

    def _skip_until(self, symbol: str) -> None:
        while not self._at("eof"):
            if self._at("symbol", symbol):
                self._advance()
                return
            self._advance()

    def _error(self, message: str) -> ParseError:
        token = self._peek()
        return ParseError(f"{message} at {token.line}:{token.column}")

    def _peek(self, offset: int = 0) -> Token:
        index = min(self.index + offset, len(self.tokens) - 1)
        return self.tokens[index]

    def _advance(self) -> Token:
        token = self.tokens[self.index]
        if token.type != "eof":
            self.index += 1
        self._last = token
        return token

    def _at(self, token_type: str, value: str | None = None) -> bool:
        token = self._peek()
        if token.type != token_type:
            return False
        return value is None or token.value == value

    def _match_symbol(self, *values: str) -> bool:
        token = self._peek()
        if token.type == "symbol" and token.value in values:
            self._advance()
            return True
        return False

    def _match_keyword(self, *values: str) -> bool:
        token = self._peek()
        if token.type == "keyword" and token.value in values:
            self._advance()
            return True
        return False

    def _at_keyword(self, *values: str) -> bool:
        token = self._peek()
        return token.type == "keyword" and token.value in values

    def _at_type(self, token_type: str) -> bool:
        return self._peek().type == token_type

    def _expect_symbol(self, value: str) -> Token:
        if self._match_symbol(value):
            return self._last
        raise self._error(f"expected {value!r}, got {self._peek().value!r}")

    def _expect_type(self, token_type: str) -> Token:
        token = self._advance()
        if token.type != token_type:
            raise self._error(f"expected {token_type}, got {token.value!r}")
        return token


def parse_source(source: str) -> SourceUnit:
    """Parse Solidity source text into a SourceUnit AST."""
    from .lexer import Lexer

    tokens = Lexer(source).tokenize()
    return Parser(tokens).parse()
