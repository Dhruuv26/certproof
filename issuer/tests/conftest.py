import os

# Child Python processes started by the tests (make_demo, the CLI, ...) must read and print UTF-8.
# Windows defaults to cp1252, which cannot decode bytes such as 0x9d inside UTF-8 text.
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
