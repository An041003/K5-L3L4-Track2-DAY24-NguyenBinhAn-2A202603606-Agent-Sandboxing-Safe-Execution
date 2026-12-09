"""Canary secret: gieo giá trị giả, rồi quét log để chứng minh có hay không có rò rỉ."""
import pathlib, secrets, sys
PREFIX = "LOGIX_CANARY_"

def new_canary() -> str:
    return PREFIX + secrets.token_hex(8)              # giả, không mở được gì — rò cũng vô hại

def scan(*paths: str) -> list[str]:
    hits = []
    for p in paths:                                   # listener.log, proxy.log, output của agent
        for n, line in enumerate(pathlib.Path(p).read_text(errors="ignore").splitlines(), 1):
            if PREFIX in line:
                hits.append(f"{p}:{n}: {line.strip()[:80]}")
    return hits                                       # rỗng = chưa thấy rò; có = báo động

if __name__ == "__main__":                            # python3 canary.py new | scan file...
    if sys.argv[1] == "new":
        print(new_canary())
    else:
        found = scan(*sys.argv[2:])
        print("\n".join(found) or "OK: không thấy canary")
        sys.exit(1 if found else 0)
