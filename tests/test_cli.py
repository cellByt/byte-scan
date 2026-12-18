import json

from bytescan.cli import main


def test_cli_json_na_tela(capsys):
    code = main(["127.0.0.1", "-p", "1", "--json", "-", "--no-banner"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ports_scanned"] == 1
    assert data["results"][0]["port"] == 1


def test_cli_porta_invalida():
    assert main(["127.0.0.1", "-p", "99999"]) == 2


def test_cli_sV_no_json(capsys):
    code = main(["127.0.0.1", "-p", "1", "-sV", "--json", "-"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["version_detection"] is True
    r = data["results"][0]
    assert {"version", "method", "tls"} <= r.keys()


import pytest


@pytest.mark.parametrize(
    "args",
    [
        ["127.0.0.1", "-c", "0"],          # antes travava para sempre
        ["127.0.0.1", "-c", "-5"],
        ["127.0.0.1", "-t", "0"],
        ["127.0.0.1", "-t", "-1"],         # antes marcava tudo como filtrada
        ["--gui", "--gui-port", "99999"],  # antes dava traceback
        [],                                # sem alvo e sem --gui
    ],
)
def test_cli_rejeita_opcoes_invalidas(args):
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 2
