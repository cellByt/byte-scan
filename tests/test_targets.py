import pytest

from bytescan.targets import expand_target, parse_ports


def test_porta_unica():
    assert parse_ports("22") == [22]


def test_lista_e_intervalo():
    assert parse_ports("80,22,1000-1002") == [22, 80, 1000, 1001, 1002]


def test_duplicadas_sao_removidas():
    assert parse_ports("22,22,20-22") == [20, 21, 22]


def test_todas_as_portas():
    ports = parse_ports("-")
    assert ports[0] == 1 and ports[-1] == 65535 and len(ports) == 65535


@pytest.mark.parametrize("ruim", ["0", "70000", "100-50", "abc", ""])
def test_portas_invalidas(ruim):
    with pytest.raises(ValueError):
        parse_ports(ruim)


def test_ip_simples():
    assert expand_target("127.0.0.1") == ["127.0.0.1"]


def test_cidr():
    assert expand_target("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]


def test_rede_grande_demais():
    with pytest.raises(ValueError):
        expand_target("10.0.0.0/8")


def test_localhost_resolve():
    assert expand_target("localhost")[0].startswith("127.")
