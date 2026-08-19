# Blockchain Smart Contract Auditor

A **static-analysis security auditor** for a subset of Solidity. It ships a
hand-rolled lexer and recursive-descent parser (no external compiler
required), six classic vulnerability detectors, a severity scorer, and
Markdown/JSON audit reports — everything runs offline.

## Features

- **Hand-rolled lexer + parser** — tokenizes and parses a practical Solidity
  subset: pragmas, contracts/interfaces/libraries, state variables, functions,
  constructors, modifiers, events, and the statement/expression forms used by
  the detectors (including `call{value: ...}` syntax).
- **Vulnerability detectors**
  - Reentrancy (external call before state write — checks-effects-interactions)
  - Integer overflow/underflow (unchecked arithmetic under pre-0.8 pragmas)
  - Unchecked `send()` results
  - `tx.origin`-based authorization
  - Visibility/access-control issues (implicit visibility, unguarded
    state-mutating public functions)
  - Hardcoded credentials (API keys, private-key material, secrets)
- **Severity scoring** — critical/high/medium/low weights and an overall risk
  score.
- **Reports** — human-readable Markdown plus machine-readable JSON with code
  snippets and remediation guidance.
- **Zero dependencies** — pure standard library; tests run fully offline.

## Install

```bash
python -m pip install -e .[dev]
```

## Usage

```bash
# Audit a contract file
python -m auditor path/to/contract.sol --out reports
# or via the entry point
solidaudit path/to/contract.sol
```

Programmatic use:

```python
from auditor import audit_source, render_markdown

source = """
pragma solidity ^0.7.6;
contract Bank {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
    }
}
"""
audit = audit_source(source)
print(audit.overall_severity, audit.risk_score)
for finding in audit.findings:
    print(finding.id, finding.severity, finding.title)
print(render_markdown(audit))
```

## Testing

```bash
python -m pytest
```

or `just test`.

## Coverage notes

The parser intentionally covers a subset of Solidity. Unsupported constructs
(such as tuple destructuring in declarations) produce a parse error rather
than a wrong AST. The detectors use the same heuristics as classic tools
(Slither, Mythril, Oyente): reentrancy detection relies on
checks-effects-interactions ordering, overflow detection is version-aware,
and access-control checks look for `onlyOwner`-style modifiers or
`msg.sender` guards.

## Legal and ethical notice

This tool is for **defensive education and audit practice**. Only audit
contracts you own or are explicitly authorized to review. Static analysis
finds many common issues but cannot prove a contract is safe: complex logic
flaws still require manual review by professional auditors, and real
deployments should undergo formal verification where assets are at stake.
