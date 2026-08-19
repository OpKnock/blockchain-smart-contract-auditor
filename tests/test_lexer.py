import pytest

from auditor.lexer import LexError, Lexer


def tokenize(source):
    return Lexer(source).tokenize()


def test_basic_tokens():
    tokens = tokenize("contract Bank { uint256 public total; }")
    types = [t.type for t in tokens]
    values = [t.value for t in tokens]
    assert types[:2] == ["keyword", "identifier"]
    assert values[:2] == ["contract", "Bank"]
    assert "keyword" in types and "symbol" in types and "eof" in types
    assert values[-1] == ""


def test_keyword_and_identifier_classes():
    tokens = tokenize("function withdraw(address to, uint256 amount) public")
    values = [t.value for t in tokens]
    assert values[0] == "function"
    assert "public" in values
    types = {t.type for t in tokens}
    assert "keyword" in types and "identifier" in types


def test_sized_type_tokens():
    tokens = tokenize("uint256 x; bytes32 y; uint8 z; int128 w;")
    values = [t.value for t in tokens]
    assert values[:8] == ["uint256", "x", ";", "bytes32", "y", ";", "uint8", "z"]


def test_numbers_with_units():
    tokens = tokenize("value = 1 ether + 30 minutes;")
    values = [t.value for t in tokens]
    assert "1 ether" in values
    assert "30 minutes" in values


def test_hex_and_decimal_numbers():
    tokens = tokenize("a = 0xdeadbeef; b = 42; c = 3.5;")
    values = [t.value for t in tokens]
    assert "0xdeadbeef" in values
    assert "42" in values
    assert "3.5" in values


def test_string_literals_with_escapes():
    tokens = tokenize('s = "hello\\nworld"; t = \'single\';')
    values = [t.value for t in tokens]
    assert 'hello\nworld' in values
    assert "single" in values


def test_comments_are_skipped():
    tokens = tokenize("// line comment\nuint256 a; /* block\ncomment */ uint256 b;")
    values = [t.value for t in tokens]
    assert values == ["uint256", "a", ";", "uint256", "b", ";", ""]


def test_operators_and_symbols():
    tokens = tokenize("a += b; c == d && e != f; g >= h; i => j; k[0]; m.n(1);")
    values = [t.value for t in tokens]
    for expected in ("+=", "==", "&&", "!=", ">=", "=>", "[", "]", ".", "(", ")", ";"):
        assert expected in values


def test_member_access_chain():
    tokens = tokenize("msg.sender.call{value: 1}()")
    values = [t.value for t in tokens]
    assert values[:5] == ["msg", ".", "sender", ".", "call"]


def test_line_numbers_tracked():
    tokens = tokenize("uint256 a;\naddress b;\n")
    a_token = next(t for t in tokens if t.value == "a")
    b_token = next(t for t in tokens if t.value == "b")
    assert a_token.line == 1
    assert b_token.line == 2


def test_column_numbers_tracked():
    tokens = tokenize("uint256 a;")
    a_token = next(t for t in tokens if t.value == "a")
    assert a_token.column == 9


def test_unterminated_string_raises():
    with pytest.raises(LexError):
        tokenize('s = "oops')


def test_unterminated_block_comment_raises():
    with pytest.raises(LexError):
        tokenize("/* oops")


def test_unexpected_character_raises():
    with pytest.raises(LexError):
        tokenize("uint256 $bad;")


def test_underscore_placeholder_is_identifier():
    tokens = tokenize("_;")
    assert tokens[0].type == "identifier"
    assert tokens[0].value == "_"
