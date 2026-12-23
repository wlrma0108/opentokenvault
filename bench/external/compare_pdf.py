"""Read PDFs nobody here made: does the proxy get the text, and does it survive?

The files are the regression tests of pdf.js, many of them broken on purpose.
`pdftotext` (poppler) is the reference, not the truth: it is wrong on some.

    python compare_pdf.py            # needs curl and pdftotext
"""

import collections
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

URL = "https://raw.githubusercontent.com/mozilla/pdf.js/v5.4.296/test/pdfs/"
HERE = Path(__file__).parent
PDFS = HERE / "data" / "pdfs"
OTV = HERE / "../../target/release/otv-proxy"
OURS = re.compile(r"\[(page \d+|no text on this page|form fields)\]")


def words(text):
    return collections.Counter(re.findall(r"\w{2,}", text))


def compare(path):
    started = time.time()
    with open(path, "rb") as f:
        otv = subprocess.run([OTV, "read-pdf"], stdin=f, capture_output=True)
    seconds = time.time() - started
    try:
        ref = subprocess.run(["pdftotext", "-q", path, "-"], capture_output=True, timeout=30).stdout
    except subprocess.TimeoutExpired:
        ref = b""
    ours = words(OURS.sub("", otv.stdout.decode()))
    ref = words(ref.decode("utf-8", "ignore"))
    return path.name, otv.returncode, seconds, sum((ours & ref).values()), sum(ref.values())


def main():
    PDFS.mkdir(parents=True, exist_ok=True)
    listing = subprocess.run(["curl", "-sSf", URL + ".gitignore"], capture_output=True, check=True, text=True).stdout
    names = [l[1:] for l in listing.splitlines() if l.startswith("!") and l.endswith(".pdf")]
    fetch = lambda n: (PDFS / n).exists() or subprocess.run(["curl", "-sf", "-o", PDFS / n, URL + n])
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(fetch, names))
    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(compare, sorted(PDFS.glob("*.pdf"))))
    print(f"{len(rows)} files; exit codes {dict(collections.Counter(r[1] for r in rows))}; slowest {max(r[2] for r in rows):.1f}s")
    read = [r for r in rows if r[1] == 0 and r[4]]
    hit, n = sum(r[3] for r in read), sum(r[4] for r in read)
    print(f"{len(read)} files with text in both: {hit}/{n} = {hit / n:.3f} of pdftotext's words")
    refused = [r[0] for r in rows if r[1] and r[4] > 20]
    print("refused although pdftotext reads more than 20 words:", ", ".join(refused) or "none")


if __name__ == "__main__":
    main()
