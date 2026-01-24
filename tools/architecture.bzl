"""The architecture diagrams, checked against the libraries in this package."""

load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("@rules_python//python:defs.bzl", "py_binary", "py_test")

_TOOL = Label(":architecture.py")

def _relative(src):
    """A source path relative to the package."""
    return src.split(":", 1)[1] if ":" in src else src

def architecture(name, spec):
    """Checks `spec` against the package's Haskell libraries, and redraws.

    Call it at the end of the BUILD file, after the libraries.

    Args:
      name: prefix of the targets: NAME_test checks, NAME_update redraws.
      spec: the hand-written part, a TOML file. The diagrams go next to it.
    """
    libraries = {}
    srcs = []
    for rule in native.existing_rules().values():
        if rule["kind"] != "_haskell_library":
            continue
        files = sorted([_relative(s) for s in rule["srcs"]])
        libraries[rule["name"]] = {"srcs": files}
        srcs += files

    write_file(
        name = name + "_manifest",
        out = name + "_manifest.json",
        content = [json.encode({"libraries": libraries})],
    )

    args = [
        "--manifest=$(rootpath :%s_manifest)" % name,
        "--spec=$(rootpath %s)" % spec,
        "--package=" + native.package_name(),
        "--update=//%s:%s_update" % (native.package_name(), name),
    ]
    data = [":%s_manifest" % name, spec] + srcs
    diagrams = native.glob([spec.rpartition("/")[0] + "/architecture*.svg" if "/" in spec else "architecture*.svg"], allow_empty = True)

    py_test(
        name = name + "_test",
        srcs = [_TOOL],
        main = _TOOL,
        args = args + ["--check"],
        data = data + diagrams,
    )

    py_binary(
        name = name + "_update",
        srcs = [_TOOL],
        main = _TOOL,
        args = args + ["--write"],
        data = data,
    )
