"""Build one offline review from Git-tracked text and the mobile checklist."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

BASE = "dc88beb8be1f5fbd8ecff44904dea067721b5c5f"


def git(*args):
    return subprocess.check_output(["git", *args]).decode()


def sources():
    files = {}
    previous = set(git('ls-tree', '-r', '--name-only', '-z', BASE).split('\0'))
    for name in git("ls-files", "-z").split("\0"):
        if not name:
            continue
        p = Path(name)
        if p.is_symlink():
            raise ValueError(name)
        try:
            files[name] = {"text": p.read_text(encoding="utf8")}
        except UnicodeDecodeError:
            files[name] = {"text": "(binary asset)", "binary": True}
    for row in git("diff", "--no-renames", "--numstat", BASE).splitlines():
        add, remove, path = row.split("\t")
        f = files.setdefault(path, {})
        f.update(add=add, remove=remove)
        if "text" not in f:
            f.update(text=git("show", BASE + ":" + path), change="removed")
        elif path not in previous:
            f.update(change="new")
        else:
            f.update(change="edited", diff=git("diff", "--no-ext-diff", "--no-color", BASE, "--", path))
    return files


def checklist(files):
    rows = files["rust/src/l4/capabilities.tsv"]["text"].splitlines()
    inventory = dict(row.split("\t", 1) for row in rows)
    if len(inventory) != len(rows):
        raise ValueError("Duplicate capability")
    layers = []
    link = re.compile(r"\[([^\]]+)\]\(\.\./([^)]+)\)")
    for block in re.split(r"^## \d+\. ", files["docs/review.md"]["text"], flags=re.M)[1:]:
        name, intro, challenge, paths, command, table = block.strip().split("\n\n")
        paths = [p for _, p in link.findall(paths)]
        if not paths or any(p not in files for p in paths):
            raise ValueError(name)
        items = []
        for line in table.splitlines()[2:]:
            key, title, level, code, check, scope = line.strip("| ").split(" | ")
            _, label, rule, limit, facts = inventory.pop(key).split("\t")
            source = link.fullmatch(code)[2]
            test, path = link.fullmatch(check).groups()
            if label != title or source not in files or level not in ("Local", "Bounded", "Held", "Connected", "Absent"):
                raise ValueError(key)
            body = files[path]["text"]
            found = re.search(r"(?m)^\s*(?:func|fn) " + re.escape(test) + r"\(", body)
            if not found and Path(path).name != test:
                raise ValueError(test)
            at = body.count("\n", 0, found.end()) + 1 if found else 1
            items.append(dict(id=key, title=title, level=level, source=source, test=test, path=path,
                              at=at, scope=scope, rule=rule, limit=limit, facts=facts))
        layers.append(dict(name=name, intro=intro, challenge=challenge.split(" — ", 1)[1],
                           paths=paths, command=command.strip("`"), items=items))
    if inventory:
        raise ValueError("Missing " + str(list(inventory)))
    return layers


files = sources()
digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
head = git("rev-parse", "--short=10", "HEAD").strip()
if git("diff", "--name-only", "HEAD"):
    head += " + edits"
data = dict(base=BASE[:10], head=head, digest=digest, layers=checklist(files), files=files)
template = files["tools/review.html"]["text"]
target = Path("target/office-review.html")
target.parent.mkdir(exist_ok=True)
target.write_text(template.replace("<!--DATA-->", json.dumps(data, ensure_ascii=False).replace("<", r"\u003c")), encoding="utf8")
print(target, head, digest[:12])
