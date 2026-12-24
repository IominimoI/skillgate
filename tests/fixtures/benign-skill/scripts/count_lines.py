"""Count lines per file extension under the current directory."""
import collections
import os

totals = collections.Counter()
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != "node_modules"]
    for name in filenames:
        ext = os.path.splitext(name)[1] or "(none)"
        with open(os.path.join(dirpath, name), errors="replace") as f:
            totals[ext] += sum(1 for _ in f)
for ext, n in totals.most_common():
    print(f"{ext:10} {n}")
