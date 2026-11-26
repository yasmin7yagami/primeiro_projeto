import pytest
from models import Computador, Impressora, RoteadorSwitch, Servidor
from repositories import MemoriaAtivoRepository
from services.risco_service import RiscoLinearService

def test_cenario_resolvido_a_mao():
    repo = MemoriaAtivoRepository()

    e1 = Servidor(101, "srv-web", "Carlos", "DC-1", vulnerabilidades=["CVE-2021-44228"])
    e2 = Servidor(102, "srv-db", "Ana", "DC-1", vulnerabilidades=["CVE-2022-22965"])
    e3 = RoteadorSwitch(103, "sw-borda", "TI", "Rack-A", vulnerabilidades=[])

    assert e1.adicionar_dependencia(102, 0.30) is True
    assert e3.adicionar_dependencia(101, 0.20) is True

    repo.salvar(e1)
    repo.salvar(e2)
    repo.salvar(e3)

    severidades = {
        "CVE-2021-44228": 10.0,
        "CVE-2022-22965": 8.0,
    }

    service = RiscoLinearService(repositorio=repo)
    res = service.calcular_risco(severidades_cve=severidades, aplicar_polimorfismo=True)

    assert res.sucesso is True
    assert res.invertivel is True
    assert res.determinante > 0.0

    assert pytest.approx(res.vetor_b[0], 0.001) == 12.5
    assert pytest.approx(res.vetor_b[1], 0.001) == 10.0
    assert pytest.approx(res.vetor_b[2], 0.001) == 0.0

    assert pytest.approx(res.vetor_x[0], 0.001) == 15.5
    assert pytest.approx(res.vetor_x[1], 0.001) == 10.0
    assert pytest.approx(res.vetor_x[2], 0.001) == 3.1

def test_polimorfismo_pondera_risco_proprio():
    repo = MemoriaAtivoRepository()

    servidor = Servidor(1, "srv-app", "Admin", "DC", vulnerabilidades=["CVE-2023-1111"])
    impressora = Impressora(2, "imp-rh", "Admin", "Sala 1", vulnerabilidades=["CVE-2023-1111"])

    repo.salvar(servidor)
    repo.salvar(impressora)

    service = RiscoLinearService(repositorio=repo)
    res = service.calcular_risco(severidades_cve={"CVE-2023-1111": 10.0}, aplicar_polimorfismo=True)

    assert res.sucesso is True
    assert res.vetor_b[0] == 12.5
    assert res.vetor_b[1] == 5.0
    assert res.vetor_b[0] > res.vetor_b[1]

def test_tabela_detalhada_consulta_aplicacao():
    repo = MemoriaAtivoRepository()
    e1 = Computador(10, "pc-analista", "Yasmin", "SOC", vulnerabilidades=["CVE-2020-0001"])
    repo.salvar(e1)

    service = RiscoLinearService(repositorio=repo)
    res = service.calcular_risco(severidades_cve={"CVE-2020-0001": 6.0})

    assert len(res.tabela_detalhada) == 1
    item = res.tabela_detalhada[0]
    assert item["id"] == 10
    assert item["hostname"] == "pc-analista"
    assert "risco_proprio" in item
    assert "risco_efetivo" in item
    assert item["risco_proprio"] == pytest.approx(6.0 * 0.85, 0.001)

def _repo_com_dependencia_ciclica_singular():
    # Contorna a validação de Ativo.adicionar_dependencia (que impede soma >= 1)
    # para simular um JSON editado à mão: A = [[0, 1], [1, 0]]  =>  I - A singular.
    repo = MemoriaAtivoRepository()
    e1 = Servidor(1, "srv-a", "Admin", "DC", vulnerabilidades=["CVE-2023-1111"])
    e2 = Servidor(2, "srv-b", "Admin", "DC", vulnerabilidades=["CVE-2023-1111"])
    e1._dependencias = {2: 1.0}
    e2._dependencias = {1: 1.0}
    repo.salvar(e1)
    repo.salvar(e2)
    return repo

def test_matriz_nao_invertivel_gera_aviso_e_nao_resolve():
    service = RiscoLinearService(repositorio=_repo_com_dependencia_ciclica_singular())
    res = service.calcular_risco(severidades_cve={"CVE-2023-1111": 10.0})

    assert res.sucesso is False
    assert res.invertivel is False
    assert abs(res.determinante) < 1e-9
    assert res.vetor_x == []
    mensagem = res.mensagem.lower()
    assert "invert" in mensagem or "singular" in mensagem

def test_resultado_nao_invertivel_serializa_json_valido():
    import json
    service = RiscoLinearService(repositorio=_repo_com_dependencia_ciclica_singular())
    res = service.calcular_risco(severidades_cve={"CVE-2023-1111": 10.0})

    # allow_nan=False: falha se houver NaN/Infinity (inválidos em JSON e rejeitados por response.json()).
    texto = json.dumps(res.to_dict(), allow_nan=False)
    assert json.loads(texto)["invertivel"] is False

def test_adicionar_dependencia_rejeita_soma_maior_ou_igual_a_um():
    e1 = Servidor(1, "srv-a", "Admin", "DC")
    assert e1.adicionar_dependencia(2, 0.6) is True
    assert e1.adicionar_dependencia(3, 0.4) is False  # soma = 1.0 violaria a dominância diagonal
    assert e1.adicionar_dependencia(1, 0.1) is False  # A_ii deve ser 0
    assert e1.adicionar_dependencia(4, 0.0) is False  # peso deve ser > 0
    assert e1.adicionar_dependencia(4, False) is False


def test_json_editado_manualmente_com_ciclo_singular_gera_nao_invertivel(tmp_path):
    import json
    from repositories import JsonAtivoRepository

    arquivo = tmp_path / "singular.json"
    arquivo.write_text(
        json.dumps([
            {
                "id_ativo": 1,
                "hostname": "srv-a",
                "responsavel": "Admin",
                "localizacao": "DC",
                "tipo": "Servidores",
                "vulnerabilidades": ["CVE-2023-1111"],
                "dependencias": {"2": 1.0},
            },
            {
                "id_ativo": 2,
                "hostname": "srv-b",
                "responsavel": "Admin",
                "localizacao": "DC",
                "tipo": "Servidores",
                "vulnerabilidades": ["CVE-2023-1111"],
                "dependencias": {"1": 1.0},
            },
        ]),
        encoding="utf-8",
    )

    repo = JsonAtivoRepository(caminho_arquivo=str(arquivo))
    res = RiscoLinearService(repositorio=repo).calcular_risco(severidades_cve={"CVE-2023-1111": 10.0})
    assert res.sucesso is False
    assert res.invertivel is False
    assert res.vetor_x == []


def test_fallback_solver_sem_numpy_mantem_paridade(monkeypatch):
    from services import risco_service

    monkeypatch.setattr(risco_service, "TEM_NUMPY", False)
    repo = MemoriaAtivoRepository()
    e1 = Servidor(101, "srv-web", "Carlos", "DC-1", vulnerabilidades=["CVE-2021-44228"])
    e2 = Servidor(102, "srv-db", "Ana", "DC-1", vulnerabilidades=["CVE-2022-22965"])
    e3 = RoteadorSwitch(103, "sw-borda", "TI", "Rack-A", vulnerabilidades=[])
    e1.adicionar_dependencia(102, 0.30)
    e3.adicionar_dependencia(101, 0.20)
    repo.salvar(e1)
    repo.salvar(e2)
    repo.salvar(e3)

    res = RiscoLinearService(repositorio=repo).calcular_risco(
        severidades_cve={"CVE-2021-44228": 10.0, "CVE-2022-22965": 8.0}
    )
    assert res.sucesso is True
    assert res.invertivel is True
    assert pytest.approx(res.vetor_x[0], 0.001) == 15.5
    assert pytest.approx(res.vetor_x[1], 0.001) == 10.0
    assert pytest.approx(res.vetor_x[2], 0.001) == 3.1

    res_sing = RiscoLinearService(repositorio=_repo_com_dependencia_ciclica_singular()).calcular_risco(
        severidades_cve={"CVE-2023-1111": 10.0}
    )
    assert res_sing.sucesso is False
    assert res_sing.invertivel is False
    assert res_sing.equipamentos_hostnames == ["srv-a", "srv-b"]
    assert res_sing.to_dict()["numero_condicao"] is None

