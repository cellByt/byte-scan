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
