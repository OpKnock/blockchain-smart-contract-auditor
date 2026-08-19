import pytest

from auditor.ast import (
    Assign,
    BinaryOp,
    CallExpr,
    ContractDef,
    IndexAccess,
    MemberAccess,
    SourceUnit,
)
from auditor.parser import ParseError, parse_source

FIXTURE = """
pragma solidity ^0.7.6;

contract Bank is Ownable {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 constant MAX = 1000;

    event Transfer(address indexed from, address indexed to, uint256 value);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        emit Transfer(msg.sender, address(this), msg.value);
    }

    function withdraw(uint256 amount) public onlyOwner returns (bool) {
        require(balances[msg.sender] >= amount);
        if (amount == 0) {
            return false;
        }
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
        return true;
    }
}
"""


def parse_fixture():
    return parse_source(FIXTURE)


def test_parses_pragma_version():
    unit = parse_fixture()
    assert isinstance(unit, SourceUnit)
    assert unit.pragma is not None
    assert unit.pragma.version == "^0.7.6"


def test_parses_contract_with_base():
    unit = parse_fixture()
    assert len(unit.contracts) == 1
    contract = unit.contracts[0]
    assert isinstance(contract, ContractDef)
    assert contract.name == "Bank"
    assert contract.kind == "contract"
    assert contract.bases == ["Ownable"]


def test_parses_state_variables():
    contract = parse_fixture().contracts[0]
    names = [var.name for var in contract.state_vars]
    assert names == ["balances", "owner", "MAX"]
    balances = contract.state_vars[0]
    assert balances.type_name.startswith("mapping(")
    assert balances.visibility == "public"
    assert contract.state_vars[2].constant is True


def test_parses_functions_and_modifiers():
    contract = parse_fixture().contracts[0]
    funcs = {f.name: f for f in contract.functions}
    assert set(funcs) == {"deposit", "withdraw"}
    withdraw = funcs["withdraw"]
    assert withdraw.visibility == "public"
    assert withdraw.modifiers == ["onlyOwner"]
    assert len(withdraw.returns) == 1
    assert withdraw.returns[0].type_name == "bool"
    assert contract.modifiers[0].name == "onlyOwner"


def test_parses_events_and_emit():
    contract = parse_fixture().contracts[0]
    assert contract.events[0].name == "Transfer"
    deposit = next(f for f in contract.functions if f.name == "deposit")
    from auditor.ast import EmitStmt
    emits = [
        stmt for stmt in deposit.body.stmts if isinstance(stmt, EmitStmt)
    ]
    assert len(emits) == 1
    assert emits[0].name == "Transfer"


def test_parses_expression_structure():
    unit = parse_source(
        """
        contract C {
            function f(address to) public {
                require(balances[msg.sender] >= amount);
                if (amount == 0) { return false; }
                msg.sender.call{value: amount}("");
                balances[msg.sender] -= amount;
            }
        }
        """
    )
    body = unit.contracts[0].functions[0].body
    exprs = [stmt.expr for stmt in body.stmts if hasattr(stmt, "expr")]
    first = exprs[0]
    assert isinstance(first, CallExpr)
    assert first.callee.name == "require"
    cond = first.args[0]
    assert isinstance(cond, BinaryOp)
    assert cond.op == ">="
    assert isinstance(cond.left, IndexAccess)
    assert isinstance(cond.left.base, MemberAccess) or cond.left.base.name == "balances"
    call = exprs[1]
    assert isinstance(call, CallExpr)
    assert isinstance(call.callee, MemberAccess)
    assert call.callee.member == "call"
    assert call.options is not None
    assert call.options[0][0] == "value"
    last = exprs[2]
    assert isinstance(last, Assign)
    assert last.op == "-="
    assert isinstance(last.target, IndexAccess)


def test_parses_assignments_and_calls():
    unit = parse_source(
        "contract C { function f() public { a = 1; b += 2; c = d(3); } }"
    )
    stmts = unit.contracts[0].functions[0].body.stmts
    assert stmts[0].expr.op == "="
    assert stmts[1].expr.op == "+="
    assert stmts[2].expr.value.callee.name == "d"


def test_parses_control_flow():
    unit = parse_source(
        """
        contract C {
            function f(uint256 n) public {
                while (n > 0) { n--; }
                for (uint256 i = 0; i < n; i++) { n += i; }
                if (n == 1) { n = 2; } else { n = 3; }
            }
        }
        """
    )
    stmts = unit.contracts[0].functions[0].body.stmts
    from auditor.ast import WhileStmt, ForStmt, IfStmt
    assert isinstance(stmts[0], WhileStmt)
    assert isinstance(stmts[1], ForStmt)
    assert isinstance(stmts[2], IfStmt)
    assert stmts[2].orelse is not None


def test_parses_constructor():
    unit = parse_source(
        "contract C { address public admin; constructor() { admin = msg.sender; } }"
    )
    func = unit.contracts[0].functions[0]
    assert func.is_constructor is True
    assert func.name == "constructor"


def test_parses_interface_and_library():
    unit = parse_source(
        """
        interface IToken {
            function transfer(address to, uint256 amount) external returns (bool);
        }
        library Math {
            function add(uint256 a, uint256 b) internal pure returns (uint256) { return a + b; }
        }
        """
    )
    kinds = {c.kind for c in unit.contracts}
    assert kinds == {"interface", "library"}


def test_parse_error_reports_location():
    with pytest.raises(ParseError) as excinfo:
        parse_source("contract C { function f( { } }")
    assert "line" in str(excinfo.value) or ":" in str(excinfo.value)


def test_unexpected_token_raises():
    with pytest.raises(ParseError):
        parse_source("contract C { } extra")
