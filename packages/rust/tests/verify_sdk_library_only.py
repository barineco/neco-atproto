import json
import subprocess
from pathlib import Path
root = Path(__file__).resolve().parents[3]
metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=root))
package = next(item for item in metadata["packages"] if item["name"] == "neco-atproto")
assert len([target for target in package["targets"] if target["kind"] == ["lib"]]) == 1
assert all("bin" not in target["kind"] for target in package["targets"])
assert "pub mod cli;" not in (root / "packages/rust/src/lib.rs").read_text()
for path in ["packages/rust/src/main.rs", "packages/rust/src/cli/command_table.rs", "packages/rust/src/cli/completions.rs", "packages/rust/src/cli/dispatch.rs", "packages/rust/src/cli/graph_ops.rs", "packages/rust/src/cli/mod.rs", "packages/rust/tests/cli_commands.rs"]:
    assert not (root / path).exists(), path
