"""Write down the copyright notices and licences of everything built into Chatty.

    python3 .github/notices.py x86_64-unknown-linux-musl THIRD-PARTY-NOTICES.txt

Most of the packages in Chatty may be copied freely as long as their notice
goes with them, so every release archive holds these. The texts come out of the
packages' own source code, which cargo has downloaded for the build. Equal texts
are there once, with the names of all the packages they belong to.
"""

import collections
import html
import json
import pathlib
import re
import subprocess
import sys

NOTICE = re.compile(r"(licen[sc]e|copying|copyright|notice|unlicense)", re.IGNORECASE)
CODE = {".rs", ".c", ".h", ".py", ".html"}
LINE = "=" * 80
MUSL = pathlib.Path("/usr/share/doc/musl/copyright")  # from Debian's and Ubuntu's package musl


def output(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


def packages(target):
    """(name and version, cargo's description) of each package that ends up in the program."""
    metadata = json.loads(output("cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target))
    described = {f"{package['name']} v{package['version']}": package for package in metadata["packages"]}
    # Not those that only help to build it (build scripts and macros).
    tree = output("cargo", "tree", "--locked", "--target", target, "--edges", "normal,no-proc-macro", "--prefix", "none", "--format", "{p}")
    names = sorted({" ".join(line.split()[:2]) for line in tree.splitlines() if line})
    return [(name, described[name]) for name in names if described[name]["name"] not in ("chatty", "secret-input")]


def notices(package):
    """The licence files in a package: its own, and those of code by others that it holds."""
    folder = pathlib.Path(package["manifest_path"]).parent
    found = (file for file in sorted(folder.rglob("*")) if NOTICE.match(file.name) and file.suffix not in CODE)
    return [file.read_text(encoding="utf-8", errors="replace").strip() for file in found if file.is_file()]


def as_text(page):
    """An HTML page as plain text."""
    page = re.sub(r"<(title|style)\b.*?</\1>", "", page, flags=re.DOTALL)
    text = html.unescape(re.sub(r"<[^>]+>", "", page))
    return re.sub(r"\n\s*\n", "\n\n", text).strip()


def main(target, file):
    texts = collections.defaultdict(list)  # a text without its spacing: [the text, packages ...]
    only_named = []
    for name, package in packages(target):
        found = notices(package)
        for text in found:
            entry = texts[" ".join(text.split())]
            if not entry:
                entry.append(text)
            if name not in entry:
                entry.append(name)
        if not found:
            assert package["license"], f"{name} does not say under which licence it is"
            only_named.append(f"{name}: {package['license']}, by {', '.join(package['authors'])}")

    sections = [("\n".join(names), text) for text, *names in texts.values()]
    if only_named:
        sections.append(("Packages that name their licence without a copy of it", "\n".join(only_named)))
    library = pathlib.Path(output("rustc", "--print", "sysroot").strip(), "share/doc/rust/COPYRIGHT-library.html")
    sections.append(("Rust's standard library", as_text(library.read_text(encoding="utf-8"))))
    if target.endswith("-musl"):
        sections.append(("musl, the C library", MUSL.read_text(encoding="utf-8").strip()))
    with open(file, "w", encoding="utf-8") as out:
        out.write("Chatty is built from the work of many people. These are their copyright notices\n")
        out.write("and licences. (Chatty's own licence is in the file LICENSE.)\n")
        for title, text in sections:
            out.write(f"\n{LINE}\n{title}\n{LINE}\n\n{text}\n")


main(*sys.argv[1:])
