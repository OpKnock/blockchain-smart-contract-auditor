import pytest

from auditor.auditor import audit_source

REENTRANCY_VULNERABLE = """
pragma solidity ^0.7.6;

contract VulnerableBank {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
    }
}
"""

REENTRANCY_PATCHED = """
pragma solidity ^0.7.6;

contract SafeBank {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        require(msg.sender.call{value: amount}(""), "transfer failed");
    }
}
"""

OVERFLOW_VULNERABLE = """
pragma solidity ^0.7.6;

contract UnsafeCounter {
    uint256 public total;

    function add(uint256 amount) public {
        total += amount;
    }

    function multiply(uint256 factor) public {
        total = total * factor;
    }
}
"""

OVERFLOW_PATCHED = """
pragma solidity ^0.8.17;

contract SafeCounter {
    uint256 public total;

    function add(uint256 amount) public {
        total += amount;
    }
}
"""

UNCHECKED_SEND_VULNERABLE = """
pragma solidity ^0.7.6;

contract Sender {
    function pay(address payable to) public {
        to.send(1 ether);
    }
}
"""

UNCHECKED_SEND_PATCHED = """
pragma solidity ^0.7.6;

contract Sender {
    function pay(address payable to) public {
        require(to.send(1 ether), "send failed");
    }
}
"""

TX_ORIGIN_VULNERABLE = """
pragma solidity ^0.7.6;

contract OriginAuth {
    address public owner;

    constructor() { owner = msg.sender; }

    function transfer(address to) public {
        require(tx.origin == owner, "not owner");
    }
}
"""

TX_ORIGIN_PATCHED = """
pragma solidity ^0.7.6;

contract OriginAuth {
    address public owner;

    constructor() { owner = msg.sender; }

    function transfer(address to) public {
        require(msg.sender == owner, "not owner");
    }
}
"""

VISIBILITY_VULNERABLE = """
pragma solidity ^0.7.6;

contract Loose {
    uint256 balance;

    function set(uint256 v) public {
        balance = v;
    }

    function get() public view returns (uint256) {
        return balance;
    }
}
"""

VISIBILITY_PATCHED = """
pragma solidity ^0.7.6;

contract Tight {
    uint256 private balance;
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function set(uint256 v) public onlyOwner {
        balance = v;
    }

    function get() public view returns (uint256) {
        return balance;
    }
}
"""

CREDENTIALS_VULNERABLE = """
pragma solidity ^0.7.6;

contract Keys {
    string public apiKey = "sk-live-1234567890";
    string secret = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    bytes32 privateKey = 0x0000000000000000000000000000000000000000000000000000000000000001;
}
"""

CREDENTIALS_PATCHED = """
pragma solidity ^0.8.17;

contract Keys {
    string public configUri = "ipfs://QmReference";

    function setConfig(string calldata uri) external {
        configUri = uri;
    }
}
"""


def finding_titles(audit):
    return [f.title for f in audit.findings]


def detector_names(audit):
    return {f.detector for f in audit.findings}


def test_reentrancy_detected_in_vulnerable_fixture():
    audit = audit_source(REENTRANCY_VULNERABLE)
    titles = finding_titles(audit)
    assert any("Reentrancy" in t for t in titles)
    finding = next(f for f in audit.findings if f.detector == "reentrancy")
    assert finding.severity == "critical"
    assert "msg.sender.call" in finding.snippet


def test_reentrancy_absent_in_patched_fixture():
    audit = audit_source(REENTRANCY_PATCHED)
    assert "reentrancy" not in detector_names(audit)


def test_overflow_detected_under_pre_08_pragma():
    audit = audit_source(OVERFLOW_VULNERABLE)
    assert "arithmetic" in detector_names(audit)
    finding = next(f for f in audit.findings if f.detector == "arithmetic")
    assert finding.severity == "high"


def test_overflow_absent_under_08_pragma():
    audit = audit_source(OVERFLOW_PATCHED)
    assert "arithmetic" not in detector_names(audit)


def test_unchecked_send_detected():
    audit = audit_source(UNCHECKED_SEND_VULNERABLE)
    assert "unchecked-send" in detector_names(audit)
    finding = next(f for f in audit.findings if f.detector == "unchecked-send")
    assert finding.severity == "high"


def test_unchecked_send_absent_when_checked():
    audit = audit_source(UNCHECKED_SEND_PATCHED)
    assert "unchecked-send" not in detector_names(audit)


def test_tx_origin_detected():
    audit = audit_source(TX_ORIGIN_VULNERABLE)
    assert "tx-origin" in detector_names(audit)
    finding = next(f for f in audit.findings if f.detector == "tx-origin")
    assert finding.severity == "medium"
    assert "tx.origin" in finding.snippet


def test_tx_origin_absent_with_msg_sender():
    audit = audit_source(TX_ORIGIN_PATCHED)
    assert "tx-origin" not in detector_names(audit)


def test_visibility_issues_detected():
    audit = audit_source(VISIBILITY_VULNERABLE)
    assert "visibility" in detector_names(audit)
    titles = finding_titles(audit)
    assert any("State variable without explicit visibility" in t for t in titles)
    assert any("without access control" in t for t in titles)


def test_visibility_issues_absent_when_guarded():
    audit = audit_source(VISIBILITY_PATCHED)
    assert "visibility" not in detector_names(audit)


def test_hardcoded_credentials_detected():
    audit = audit_source(CREDENTIALS_VULNERABLE)
    assert "hardcoded-credentials" in detector_names(audit)
    titles = finding_titles(audit)
    assert any("Hardcoded credential" in t for t in titles)
    assert any("private key" in t.lower() for t in titles)


def test_hardcoded_credentials_absent_when_clean():
    audit = audit_source(CREDENTIALS_PATCHED)
    assert "hardcoded-credentials" not in detector_names(audit)


def test_all_detectors_run_on_clean_contract():
    clean = """
    pragma solidity ^0.8.17;

    contract Clean {
        uint256 private balance;
        address public owner;

        modifier onlyOwner() {
            require(msg.sender == owner, "not owner");
            _;
        }

        function set(uint256 v) public onlyOwner {
            balance = v;
        }

        function get() public view returns (uint256) {
            return balance;
        }
    }
    """
    audit = audit_source(clean)
    assert audit.findings == []


def test_finding_ids_are_sequential():
    audit = audit_source(REENTRANCY_VULNERABLE)
    ids = [f.id for f in audit.findings]
    assert ids == [f"F-{i}" for i in range(1, len(ids) + 1)]


def test_snippets_come_from_source():
    audit = audit_source(REENTRANCY_VULNERABLE)
    finding = next(f for f in audit.findings if f.detector == "reentrancy")
    assert finding.snippet.startswith("msg.sender.call")
