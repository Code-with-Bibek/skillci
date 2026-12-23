"""Zero-dependency test runner (pytest-compatible test file, no pytest needed)."""
import inspect, sys, tempfile, traceback
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import test_skillci as t

class Cap:
    def __init__(self): self._out = ""
    def readouterr(self):
        class R: pass
        r = R(); r.out = self._out; return r

passed = failed = 0
for name, fn in sorted(vars(t).items()):
    if not name.startswith("test_") or not callable(fn):
        continue
    kwargs, tmp = {}, None
    params = inspect.signature(fn).parameters
    if "tmp_path" in params:
        tmp = tempfile.TemporaryDirectory(); kwargs["tmp_path"] = Path(tmp.name)
    if "capsys" in params:
        import io, contextlib
        cap = Cap(); buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                fn(**kwargs, capsys=cap)
            cap._out = buf.getvalue()
            # json test reads capsys after main() inside fn; rerun pattern unsupported
            passed += 1; print(f"PASS {name} (capsys approximated)")
        except Exception:
            failed += 1; print(f"FAIL {name}"); traceback.print_exc()
        continue
    try:
        fn(**kwargs); passed += 1; print(f"PASS {name}")
    except Exception:
        failed += 1; print(f"FAIL {name}"); traceback.print_exc()
    finally:
        if tmp: tmp.cleanup()
print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
