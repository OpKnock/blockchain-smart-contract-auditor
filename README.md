# Blockchain Smart Contract Auditor

A static-analysis security auditor for Solidity. It ships a hand-rolled lexer and recursive-descent parser (no external compiler required), six classic vulnerability detectors, a severity scorer, and Markdown/JSON audit reports — everything runs offline.

## Overview

The Blockchain Smart Contract Auditor is an educational security tool designed to demonstrate static analysis techniques for Solidity smart contracts. This tool helps developers and security researchers understand common smart contract vulnerabilities and how to detect them in a controlled, educational environment.

**Important:** This tool is intended solely for educational and authorized smart contract audit purposes. Only audit contracts you own or have explicit written permission to review. Unauthorized testing of smart contracts may violate applicable terms of service and blockchain platform policies.

## Features

### Hand-Rolled Parser

The auditor includes a custom lexer and recursive-descent parser that handles a practical Solidity subset:

- **Pragma directives**: Version specification and compiler requirements
- **Contracts/Interfaces/Libraries**: Contract definitions and inheritance
- **State variables**: State variable declarations and visibility
- **Functions**: Function declarations, modifiers, and internal/External visibility
- **Constructors**: Contract constructor functions
- **Events**: Event declaration and emission
- **Statements and expressions**: Including `call{value: ...}` syntax

### Six Classic Vulnerability Detectors

| Detector | Description | Severity |
|----------|-------------|----------|
| **Reentrancy** | External call before state write — checks-effects-interactions pattern | Critical |
| **Integer Overflow/Underflow** | Unchecked arithmetic under pre-0.8 pragma versions | High |
| **Unchecked send() results** | External call results not checked for success/failure | High |
| **tx.origin-based authorization** | Use of tx.origin for authorization (deprecated pattern) | Critical |
| **Visibility/access-control issues** | Implicit visibility, unguarded state-mutating public functions | Medium |
| **Hardcoded credentials** | API keys, private-key material, secrets embedded in code | High |

### Severity Scoring

- **Critical**: Issues that can lead to significant loss of funds or complete system compromise
- **High**: Issues that can lead to significant loss or serious security compromises
- **Medium**: Issues that can lead to unexpected behavior or limited exploitation
- **Low**: Information-only issues or minor concerns

### Report Generation

- **Markdown**: Human-readable reports with finding details and remediation guidance
- **JSON**: Machine-readable reports with code snippets and structured data
- **Combined output**: Both formats available simultaneously

## Installation

### Requirements

- Python 3.8+
- `pip install -e .[dev]` for development mode with test dependencies

### Setup

```bash
# Create and activate virtual environment
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS/Linux

# Install with dev dependencies
pip install -e .[dev]
```

### Verify Installation

```bash
python -m pytest --version
python -m auditor --help
```

## Usage Examples

### Audit a Contract File

```bash
# Audit a specific contract file and output to reports directory
python -m auditor path/to/contract.sol --out reports

# Or via the entry point command
solidaudit path/to/contract.sol
```

### Programmatic Use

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

# Run the audit
audit = audit_source(source)

# Print overall severity and risk score
print(audit.overall_severity, audit.risk_score)

# Print each finding
for finding in audit.findings:
    print(finding.id, finding.severity, finding.title)

# Render markdown report
print(render_markdown(audit))
```

## Testing

```bash
python -m pytest
```

or `just test`.

The test suite includes comprehensive Solidity static analysis tests that run fully offline.