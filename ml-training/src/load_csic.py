"""Parser for the raw CSIC 2010 HTTP dataset files.

Each file is a sequence of raw HTTP/1.1 requests:

    METHOD http://localhost:8080/path?query HTTP/1.1
    Header: value
    ...
    <blank line>
    body (POST/PUT only, one line)
    <blank lines>

Only the request components that MiniShop can also provide are kept: method,
path, query, body size and content type. Headers such as Cookie are discarded
on load, which mirrors the privacy rules of the live agent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "raw" / "csic2010"

FILES = {
    "normalTrafficTraining.txt": "normal",
    "normalTrafficTest.txt": "normal",
    "anomalousTrafficTest.txt": "anomalous",
}

_REQUEST_LINE = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/\d\.\d$")


@dataclass
class RawRequest:
    method: str
    url: str
    headers: dict[str, str]
    body: str


def _split_url(url: str) -> tuple[str, str]:
    """Absolute URL -> (raw path, raw query). No decoding, no normalization."""
    rest = url
    scheme = rest.find("://")
    if scheme != -1:
        slash = rest.find("/", scheme + 3)
        rest = "/" if slash == -1 else rest[slash:]
    rest = rest.split("#", 1)[0]
    path, _, query = rest.partition("?")
    return path or "/", query


def parse_file(path: Path) -> list[RawRequest]:
    requests: list[RawRequest] = []
    current: RawRequest | None = None
    in_headers = False

    with path.open("r", encoding="latin-1", newline="") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            match = _REQUEST_LINE.match(line)
            if match:
                if current is not None:
                    requests.append(current)
                current = RawRequest(method=match.group(1), url=match.group(2), headers={}, body="")
                in_headers = True
                continue
            if current is None:
                continue
            if in_headers:
                if line == "":
                    in_headers = False
                elif ":" in line:
                    name, _, value = line.partition(":")
                    current.headers[name.strip().lower()] = value.strip()
            elif line:
                current.body = line if not current.body else current.body + "\n" + line

    if current is not None:
        requests.append(current)
    return requests


def load_csic(data_dir: Path = DATA_DIR) -> pd.DataFrame:
    """Loads the three files into one DataFrame with a binary label."""
    rows = []
    for filename, label in FILES.items():
        for i, req in enumerate(parse_file(data_dir / filename)):
            path, query = _split_url(req.url)
            rows.append(
                {
                    "source_file": filename,
                    "index_in_file": i,
                    "method": req.method,
                    "path": path,
                    "query": query,
                    "body": req.body,
                    "content_type": req.headers.get("content-type"),
                    "content_length": int(req.headers["content-length"])
                    if req.headers.get("content-length", "").isdigit()
                    else len(req.body.encode("latin-1")),
                    "label": label,
                }
            )
    df = pd.DataFrame(rows)
    df["y"] = (df["label"] == "anomalous").astype(int)
    return df


if __name__ == "__main__":
    frame = load_csic()
    print(frame.groupby(["source_file", "method"]).size())
    print(frame.head())
