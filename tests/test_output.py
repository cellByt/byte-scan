from rich.console import Console

from bytescan.models import PortResult, PortState, ScanReport
from bytescan.output import print_table
from bytescan.tls import TlsInfo


def render(report, **kw):
    console = Console(record=True, width=200)
    print_table(report, console, **kw)
    return console.export_text()


def test_tabela_mostra_versao_tls_e_explicacao():
    r = PortResult("10.0.0.1", 2222, PortState.OPEN, "ssh", "SSH-2.0-OpenSSH_9.6",
                   version="OpenSSH 9.6", method="banner")
    t = PortResult("10.0.0.1", 8443, PortState.OPEN, "https", "HTTP/1.1 200 OK",
                   version="nginx 1.25", method="banner",
                   tls=TlsInfo(version="TLSv1.3", subject="lab.local", expired=True))
    report = ScanReport(["10.0.0.1"], 2, "agora", version_detection=True, results=[r, t])
    out = render(report, explain_mode=True)
    assert "VERSÃO" in out and "OpenSSH 9.6" in out
    assert "o banner revelou ssh" in out
    assert "CN=lab.local" in out and "EXPIRADO" in out


def test_palpite_aparece_com_interrogacao_no_sV():
    r = PortResult("10.0.0.1", 6379, PortState.OPEN, "redis")
    report = ScanReport(["10.0.0.1"], 1, "agora", version_detection=True, results=[r])
    assert "redis?" in render(report)


def test_banner_com_markup_e_escapado():
    r = PortResult("10.0.0.1", 9999, PortState.OPEN, "unknown", "[binário] [red]oi[/red]")
    out = render(ScanReport(["10.0.0.1"], 1, "agora", results=[r]))
    assert "[binário] [red]oi[/red]" in out
