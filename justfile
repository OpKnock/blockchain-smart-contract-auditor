default:
    just test

test:
    python -m pytest

install:
    python -m pip install -e .

audit: source
    python -m auditor {{source}} --out reports

clean:
    -rmdir /s /q reports 2>nul
