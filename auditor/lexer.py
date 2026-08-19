"""A small hand-rolled lexer for a subset of Solidity.

Produces a flat token stream with line/column positions that the parser
turns into an AST.  Comments and whitespace are discarded.
"""

from __future__ import annotations

from dataclasses import dataclass

KEYWORDS = {
    "pragma",
    "solidity",
    "contract",
    "interface",
    "library",
    "function",
    "modifier",
    "event",
    "constructor",
    "returns",
    "return",
    "if",
    "else",
    "while",
    "for",
    "do",
    "break",
    "continue",
    "require",
    "assert",
    "revert",
    "emit",
    "mapping",
    "memory",
    "storage",
    "calldata",
    "payable",
    "view",
    "pure",
    "constant",
    "immutable",
    "public",
    "private",
    "internal",
    "external",
    "indexed",
    "address",
    "bool",
    "string",
    "uint",
    "int",
    "bytes",
    "fixed",
    "ufixed",
    "byte",
    "enum",
    "struct",
    "true",
    "false",
    "new",
    "delete",
    "using",
    "is",
    "import",
    "unchecked",
    "receive",
    "fallback",
    "anonymous",
    "virtual",
    "override",
}

TYPE_PREFIXES = ("uint", "int", "bytes", "fixed", "ufixed")

UNIT_SUFFIXES = (
    "wei",
    "gwei",
    "szabo",
    "finney",
    "ether",
    "seconds",
    "minutes",
    "hours",
    "days",
    "weeks",
    "years",
)

SYMBOLS = (
    "=>",
    "==",
    "!=",
    "<=",
    ">=",
    "&&",
    "||",
    "++",
    "--",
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
    "**",
    "<<",
    ">>",
    "->",
    "=",
    "+",
    "-",
    "*",
    "/",
    "%",
    "<",
    ">",
    "!",
    "&",
    "|",
    "^",
    "~",
    "?",
    ":",
    "(",
    ")",
    "{",
    "}",
    "[",
    "]",
    ";",
    ",",
    ".",
)


@dataclass(frozen=True)
class Token:
    """A single lexical token."""

    type: str
    value: str
    line: int
    column: int

    def __repr__(self) -> str:
        return f"Token({self.type}, {self.value!r}, {self.line}:{self.column})"


class LexError(ValueError):
    """Raised when the source cannot be tokenized."""


def is_type_token(token: Token) -> bool:
    """True if a token names a type (including sized uint256/bytes32...)."""
    if token.type != "keyword":
        return False
    if token.value in {"address", "bool", "string", "mapping", "byte", "enum", "struct"}:
        return True
    return any(
        token.value == prefix
        or (
            token.value.startswith(prefix)
            and token.value[len(prefix) :].isdigit()
        )
        for prefix in TYPE_PREFIXES
    )


class Lexer:
    """Tokenize a subset of Solidity source text."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.pos = 0
        self.line = 1
        self.column = 1

    def _peek(self, offset: int = 0) -> str:
        index = self.pos + offset
        if index >= len(self.source):
            return ""
        return self.source[index]

    def _advance(self) -> str:
        char = self.source[self.pos]
        self.pos += 1
        if char == "\n":
            self.line += 1
            self.column = 1
        else:
            self.column += 1
        return char

    def _error(self, message: str) -> LexError:
        return LexError(f"{message} at {self.line}:{self.column}")

    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        while self.pos < len(self.source):
            char = self._peek()
            if char in " \t\r\n":
                self._advance()
                continue
            if char == "/" and self._peek(1) == "/":
                self._skip_line_comment()
                continue
            if char == "/" and self._peek(1) == "*":
                self._skip_block_comment()
                continue
            if char == '"' or char == "'":
                tokens.append(self._read_string())
                continue
            if char.isdigit() or (char == "." and self._peek(1).isdigit()):
                tokens.append(self._read_number())
                continue
            if char.isalpha() or char == "_":
                tokens.append(self._read_word())
                continue
            tokens.append(self._read_symbol())
        tokens.append(Token("eof", "", self.line, self.column))
        return tokens

    def _skip_line_comment(self) -> None:
        while self.pos < len(self.source) and self._peek() != "\n":
            self._advance()

    def _skip_block_comment(self) -> None:
        start = (self.line, self.column)
        self._advance()
        self._advance()
        while self.pos < len(self.source):
            if self._peek() == "*" and self._peek(1) == "/":
                self._advance()
                self._advance()
                return
            self._advance()
        raise self._error(f"unterminated block comment starting at {start[0]}:{start[1]}")

    def _read_string(self) -> Token:
        start_line, start_column = self.line, self.column
        quote = self._advance()
        value: list[str] = []
        while self.pos < len(self.source):
            char = self._advance()
            if char == quote:
                return Token("string", "".join(value), start_line, start_column)
            if char == "\\":
                if self.pos >= len(self.source):
                    break
                escape = self._advance()
                mapping = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}
                value.append(mapping.get(escape, escape))
            else:
                value.append(char)
        raise self._error("unterminated string literal")

    def _read_number(self) -> Token:
        start_line, start_column = self.line, self.column
        chars: list[str] = []
        if self._peek() == "0" and self._peek(1) in ("x", "X"):
            chars.append(self._advance())
            chars.append(self._advance())
            while self._peek() and (
                self._peek().isdigit()
                or self._peek().lower() in "abcdef"
                or self._peek() == "_"
            ):
                chars.append(self._advance())
        else:
            while self._peek() and (self._peek().isdigit() or self._peek() == "_"):
                chars.append(self._advance())
            if self._peek() == "." and self._peek(1).isdigit():
                chars.append(self._advance())
                while self._peek() and (self._peek().isdigit() or self._peek() == "_"):
                    chars.append(self._advance())
        value = "".join(chars).replace("_", "")
        save_pos, save_line, save_column = self.pos, self.line, self.column
        spacing: list[str] = []
        while self._peek() in (" ", "\t"):
            spacing.append(self._advance())
        unit = ""
        if self._peek().isalpha():
            for candidate in UNIT_SUFFIXES:
                if self.source.startswith(candidate, self.pos):
                    unit = candidate
                    break
        if unit:
            for _ in unit:
                self._advance()
            value += "".join(spacing) + unit
        else:
            self.pos, self.line, self.column = save_pos, save_line, save_column
        return Token("number", value, start_line, start_column)

    def _read_word(self) -> Token:
        start_line, start_column = self.line, self.column
        chars: list[str] = []
        while self._peek() and (self._peek().isalnum() or self._peek() == "_"):
            chars.append(self._advance())
        value = "".join(chars)
        token_type = "keyword" if value in KEYWORDS else "identifier"
        return Token(token_type, value, start_line, start_column)

    def _read_symbol(self) -> Token:
        start_line, start_column = self.line, self.column
        for symbol in SYMBOLS:
            if self.source.startswith(symbol, self.pos):
                for _ in symbol:
                    self._advance()
                return Token("symbol", symbol, start_line, start_column)
        raise self._error(f"unexpected character {self._peek()!r}")
