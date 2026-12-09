import os
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("script", "fixture"),
    [("make_idbs.sh", "tiny"), ("make_handler_hierarchy_idbs.sh", "handler_hierarchy")],
)
@pytest.mark.parametrize("exit_code", [0, 7])
def test_generation_uses_one_private_profile_and_releases_it(tmp_path, script, fixture, exit_code):
    live = tmp_path / "user profile"
    (live / "plugins").mkdir(parents=True)
    for name in ["ida.reg", "ida-config.json", "idapro_example.hexlic", "plugins/unrelated.py"]:
        (live / name).write_text(name)
    idat = tmp_path / "fake idat"
    idat.write_text(
        "#!/bin/sh\nset -eu\n"
        'test -z "$(ls -A "$IDAUSR/plugins")"\n'
        'for n in ida.reg ida-config.json idapro_example.hexlic; do test "$(cat "$IDAUSR/$n")" = "$n"; done\n'
        'printf "%s\\n" "$IDAUSR" >> "$CAPTURE"\n'
        'touch "${4#-o}"\n'
        'exit "$EXIT_CODE"\n'
    )
    idat.chmod(0o700)
    logs = tmp_path / "profiles"
    outputs = tmp_path / "generated"
    env = {
        **os.environ,
        "IDAUSR": str(live),
        "IDA_IDAT": str(idat),
        "TMPDIR": str(tmp_path),
        "FIXTURES_IDB_DIR": str(outputs),
        "EXIT_CODE": str(exit_code),
        "CAPTURE": str(logs),
    }
    path = Path(__file__).resolve().parents[1] / "fixtures/scripts" / script
    result = subprocess.run(["bash", path], env=env)
    assert result.returncode == exit_code
    profiles = logs.read_text().splitlines()
    assert len(profiles) == (1 if exit_code else 2)
    assert len(set(profiles)) == 1
    assert not Path(profiles[0]).exists()
    assert (live / "plugins/unrelated.py").is_file()
    if not exit_code:
        assert sorted(p.name for p in outputs.iterdir()) == [f"{fixture}.i64", f"{fixture}_stripped.i64"]
