import math
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Dict, List, Optional


def _parse_bool(valor: Any, default: bool = True) -> bool:
    if isinstance(valor, bool):
        return valor
    if isinstance(valor, (int, float)):
        return bool(valor)
    if isinstance(valor, str):
        v = valor.strip().lower()
        if v in ("true", "1", "sim", "yes", "s", "y", "on"):
            return True
        if v in ("false", "0", "nao", "não", "no", "n", "off", ""):
            return False
    return default

class TipoAtivo(Enum):
    SERVIDORES = "Servidores"
    ROTEADORES_SWITCHES = "Roteadores/Switches"
    COMPUTADORES = "Computadores"
    IMPRESSORAS = "Impressoras"

class Vulnerabilidade:

    def __init__(
        self,
        cve: str,
        cvss: Optional[float] = None,
        severidade: Optional[str] = None,
        descricao: str = "",
    ):
        self._cve = cve.strip().upper()
        self._cvss = cvss
        self._severidade = severidade
        self._descricao = descricao

    @property
    def cve(self) -> str:
        return self._cve

    @property
    def cvss(self) -> Optional[float]:
        return self._cvss

    @property
    def severidade(self) -> Optional[str]:
        return self._severidade

    @property
    def descricao(self) -> str:
        return self._descricao

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve": self._cve,
            "cvss": self._cvss,
            "severidade": self._severidade,
            "descricao": self._descricao,
        }

    @classmethod
    def from_dict(cls, dados: Any) -> "Vulnerabilidade":
        if isinstance(dados, str):
            return cls(cve=dados)
        elif isinstance(dados, dict):
            return cls(
                cve=dados.get("cve", dados.get("id", "")),
                cvss=dados.get("cvss"),
                severidade=dados.get("severidade"),
                descricao=dados.get("descricao", ""),
            )
        return cls(cve=str(dados))

    def __str__(self) -> str:
        return self._cve

    def __repr__(self) -> str:
        return f"Vulnerabilidade(cve='{self._cve}')"

class Ativo(ABC):

    def __init__(
        self,
        id_ativo: int,
        hostname: str,
        responsavel: str,
        localizacao: str,
        tipo: str,
        vulnerabilidades: Optional[List[str]] = None,
        dependencias: Optional[Dict[int, float]] = None,
        validar_dependencias: bool = True,
    ):
        self._id_ativo = int(id_ativo)
        self._hostname = hostname.strip() if isinstance(hostname, str) else str(hostname)
        self._responsavel = responsavel.strip() if isinstance(responsavel, str) else str(responsavel)
        self._localizacao = localizacao.strip() if isinstance(localizacao, str) else str(localizacao)
        self._tipo = tipo
        self._vulnerabilidades: List[str] = []
        if vulnerabilidades:
            for cve in vulnerabilidades:
                if isinstance(cve, str):
                    self.adicionar_vulnerabilidade(cve)
        self._dependencias: Dict[int, float] = {}
        if dependencias and isinstance(dependencias, dict):
            for k, v in dependencias.items():
                try:
                    id_dep = int(k)
                    peso_dep = float(v)
                except (TypeError, ValueError):
                    continue
                if validar_dependencias:
                    self.adicionar_dependencia(id_dep, peso_dep)
                elif math.isfinite(peso_dep):
                    self._dependencias[id_dep] = peso_dep

    @property
    def id_ativo(self) -> int:
        return self._id_ativo

    @property
    def hostname(self) -> str:
        return self._hostname

    @hostname.setter
    def hostname(self, valor: str):
        self._hostname = valor.strip() if isinstance(valor, str) else str(valor).strip()

    @property
    def responsavel(self) -> str:
        return self._responsavel

    @responsavel.setter
    def responsavel(self, valor: str):
        self._responsavel = valor.strip() if isinstance(valor, str) else str(valor).strip()

    @property
    def localizacao(self) -> str:
        return self._localizacao

    @localizacao.setter
    def localizacao(self, valor: str):
        self._localizacao = valor.strip() if isinstance(valor, str) else str(valor).strip()

    @property
    def tipo(self) -> str:
        return self._tipo

    @property
    def vulnerabilidades(self) -> List[str]:
        return list(self._vulnerabilidades)

    def adicionar_vulnerabilidade(self, cve: str) -> bool:
        if not isinstance(cve, str):
            return False
        cve_limpo = cve.strip().upper()
        if not cve_limpo:
            return False
        if cve_limpo not in self._vulnerabilidades:
            self._vulnerabilidades.append(cve_limpo)
            return True
        return False

    def remover_vulnerabilidade(self, cve: str) -> bool:
        if not isinstance(cve, str):
            return False
        cve_limpo = cve.strip().upper()
        if cve_limpo in self._vulnerabilidades:
            self._vulnerabilidades.remove(cve_limpo)
            return True
        return False

    def adicionar_dependencia(self, id_equipamento: int, fracao_risco: float) -> bool:
        if isinstance(id_equipamento, bool) or isinstance(fracao_risco, bool):
            return False
        id_eq = int(id_equipamento)
        if id_eq <= 0 or id_eq == self._id_ativo:
            return False

        peso = float(fracao_risco)
        if not math.isfinite(peso) or not (0.0 < peso < 1.0):
            return False

        soma_outras = sum(v for k, v in self._dependencias.items() if k != id_eq)
        if (soma_outras + peso) >= 1.0:
            return False

        self._dependencias[id_eq] = peso
        return True

    def remover_dependencia(self, id_equipamento: int) -> bool:
        id_eq = int(id_equipamento)
        if id_eq in self._dependencias:
            del self._dependencias[id_eq]
            return True
        return False

    def obter_dependencias(self) -> Dict[int, float]:
        return dict(self._dependencias)

    @abstractmethod
    def exibir_detalhes(self) -> str:
        pass

    @abstractmethod
    def fator_exposicao(self) -> float:
        pass

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id_ativo": self._id_ativo,
            "hostname": self._hostname,
            "responsavel": self._responsavel,
            "localizacao": self._localizacao,
            "tipo": self._tipo,
            "vulnerabilidades": list(self._vulnerabilidades),
            "dependencias": {int(k): float(v) for k, v in self._dependencias.items()},
        }

    def __getitem__(self, item: str):
        if item in ("id", "id_ativo"):
            return self._id_ativo
        if item == "hostname":
            return self._hostname
        if item == "responsavel":
            return self._responsavel
        if item == "localizacao":
            return self._localizacao
        if item == "tipo":
            return self._tipo
        if item == "vulnerabilidades":
            return list(self._vulnerabilidades)
        if item == "dependencias":
            return dict(self._dependencias)
        raise KeyError(f"Chave '{item}' inválida para Ativo")

    def get(self, item: str, default=None):
        try:
            return self[item]
        except KeyError:
            return default

Equipamento = Ativo
Equipamentos = Ativo

class Servidor(Ativo):

    def __init__(
        self,
        id_ativo: int,
        hostname: str,
        responsavel: str,
        localizacao: str,
        vulnerabilidades: Optional[List[str]] = None,
        dependencias: Optional[Dict[int, float]] = None,
        sistema_operacional: str = "Linux Server / Windows Server",
        funcao: str = "Serviços e Banco de Dados",
        **kwargs,
    ):
        super().__init__(
            id_ativo=id_ativo,
            hostname=hostname,
            responsavel=responsavel,
            localizacao=localizacao,
            tipo=TipoAtivo.SERVIDORES.value,
            vulnerabilidades=vulnerabilidades,
            dependencias=dependencias,
            validar_dependencias=kwargs.get("validar_dependencias", True),
        )
        self.sistema_operacional = sistema_operacional
        self.funcao = funcao

    def exibir_detalhes(self) -> str:
        return (
            f"[Servidor] ID {self.id_ativo} | Hostname: {self.hostname} | "
            f"SO: {self.sistema_operacional} | Função: {self.funcao}"
        )

    def fator_exposicao(self) -> float:
        return 1.25

    def to_dict(self) -> Dict[str, Any]:
        dados = super().to_dict()
        dados["sistema_operacional"] = self.sistema_operacional
        dados["funcao"] = self.funcao
        return dados

class RoteadorSwitch(Ativo):

    def __init__(
        self,
        id_ativo: int,
        hostname: str,
        responsavel: str,
        localizacao: str,
        vulnerabilidades: Optional[List[str]] = None,
        dependencias: Optional[Dict[int, float]] = None,
        qtd_portas: int = 24,
        camada: str = "L2 / L3",
        **kwargs,
    ):
        super().__init__(
            id_ativo=id_ativo,
            hostname=hostname,
            responsavel=responsavel,
            localizacao=localizacao,
            tipo=TipoAtivo.ROTEADORES_SWITCHES.value,
            vulnerabilidades=vulnerabilidades,
            dependencias=dependencias,
            validar_dependencias=kwargs.get("validar_dependencias", True),
        )
        self._qtd_portas = 24
        self.qtd_portas = qtd_portas
        self.camada = camada

    @property
    def qtd_portas(self) -> int:
        return self._qtd_portas

    @qtd_portas.setter
    def qtd_portas(self, valor: Any):
        try:
            portas = int(valor) if valor not in (None, "") and not isinstance(valor, bool) else 24
        except (TypeError, ValueError):
            portas = 24
        self._qtd_portas = max(1, min(portas, 1024))

    def exibir_detalhes(self) -> str:
        return (
            f"[Roteador/Switch] ID {self.id_ativo} | Hostname: {self.hostname} | "
            f"Portas: {self.qtd_portas} | Camada: {self.camada}"
        )

    def fator_exposicao(self) -> float:
        return 1.10

    def to_dict(self) -> Dict[str, Any]:
        dados = super().to_dict()
        dados["qtd_portas"] = self.qtd_portas
        dados["camada"] = self.camada
        return dados

class Computador(Ativo):

    def __init__(
        self,
        id_ativo: int,
        hostname: str,
        responsavel: str,
        localizacao: str,
        vulnerabilidades: Optional[List[str]] = None,
        dependencias: Optional[Dict[int, float]] = None,
        sistema_operacional: str = "Windows 11 / Ubuntu Desktop",
        departamento: str = "Operações / TI",
        **kwargs,
    ):
        super().__init__(
            id_ativo=id_ativo,
            hostname=hostname,
            responsavel=responsavel,
            localizacao=localizacao,
            tipo=TipoAtivo.COMPUTADORES.value,
            vulnerabilidades=vulnerabilidades,
            dependencias=dependencias,
            validar_dependencias=kwargs.get("validar_dependencias", True),
        )
        self.sistema_operacional = sistema_operacional
        self.departamento = departamento

    def exibir_detalhes(self) -> str:
        return (
            f"[Computador] ID {self.id_ativo} | Hostname: {self.hostname} | "
            f"Usuário: {self.responsavel} | Depto: {self.departamento}"
        )

    def fator_exposicao(self) -> float:
        return 0.85

    def to_dict(self) -> Dict[str, Any]:
        dados = super().to_dict()
        dados["sistema_operacional"] = self.sistema_operacional
        dados["departamento"] = self.departamento
        return dados

class Impressora(Ativo):

    def __init__(
        self,
        id_ativo: int,
        hostname: str,
        responsavel: str,
        localizacao: str,
        vulnerabilidades: Optional[List[str]] = None,
        dependencias: Optional[Dict[int, float]] = None,
        tipo_impressao: str = "Laser Corporativa",
        suporta_colorido: bool = True,
        **kwargs,
    ):
        super().__init__(
            id_ativo=id_ativo,
            hostname=hostname,
            responsavel=responsavel,
            localizacao=localizacao,
            tipo=TipoAtivo.IMPRESSORAS.value,
            vulnerabilidades=vulnerabilidades,
            dependencias=dependencias,
            validar_dependencias=kwargs.get("validar_dependencias", True),
        )
        self.tipo_impressao = tipo_impressao
        self._suporta_colorido = True
        self.suporta_colorido = suporta_colorido

    @property
    def suporta_colorido(self) -> bool:
        return self._suporta_colorido

    @suporta_colorido.setter
    def suporta_colorido(self, valor: Any):
        self._suporta_colorido = _parse_bool(valor, default=True)

    def exibir_detalhes(self) -> str:
        return (
            f"[Impressora] ID {self.id_ativo} | Hostname: {self.hostname} | "
            f"Tipo Impressão: {self.tipo_impressao} | Colorida: {'Sim' if self.suporta_colorido else 'Não'}"
        )

    def fator_exposicao(self) -> float:
        return 0.50

    def to_dict(self) -> Dict[str, Any]:
        dados = super().to_dict()
        dados["tipo_impressao"] = self.tipo_impressao
        dados["suporta_colorido"] = self.suporta_colorido
        return dados

class AtivoFactory:

    MAPA_CLASSES = {
        TipoAtivo.SERVIDORES.value: Servidor,
        "SERVIDORES": Servidor,
        TipoAtivo.ROTEADORES_SWITCHES.value: RoteadorSwitch,
        "ROTEADORES_SWITCHES": RoteadorSwitch,
        TipoAtivo.COMPUTADORES.value: Computador,
        "COMPUTADORES": Computador,
        TipoAtivo.IMPRESSORAS.value: Impressora,
        "IMPRESSORAS": Impressora,
    }

    @classmethod
    def tipo_valido(cls, tipo: str) -> bool:
        return isinstance(tipo, str) and tipo in cls.MAPA_CLASSES

    @classmethod
    def criar_ativo(
        cls,
        id_ativo: int,
        hostname: str,
        responsavel: str,
        localizacao: str,
        tipo: str,
        vulnerabilidades: Optional[List[str]] = None,
        dependencias: Optional[Dict[int, float]] = None,
        **kwargs,
    ) -> Ativo:
        classe_ativo = cls.MAPA_CLASSES.get(tipo, Servidor)
        return classe_ativo(
            id_ativo=id_ativo,
            hostname=hostname,
            responsavel=responsavel,
            localizacao=localizacao,
            vulnerabilidades=vulnerabilidades,
            dependencias=dependencias,
            **kwargs,
        )

    @classmethod
    def from_dict(
        cls, id_ativo: int, dados: Dict[str, Any], validar_dependencias: bool = True
    ) -> Ativo:
        tipo = dados.get("tipo", TipoAtivo.SERVIDORES.value)
        classe_ativo = cls.MAPA_CLASSES.get(tipo, Servidor)
        atributos_extras = {
            k: v
            for k, v in dados.items()
            if k not in [
                "id",
                "id_ativo",
                "hostname",
                "responsavel",
                "localizacao",
                "tipo",
                "vulnerabilidades",
                "dependencias",
                "validar_dependencias",
            ]
        }
        return classe_ativo(
            id_ativo=int(id_ativo),
            hostname=dados.get("hostname", ""),
            responsavel=dados.get("responsavel", ""),
            localizacao=dados.get("localizacao", ""),
            vulnerabilidades=dados.get("vulnerabilidades", []),
            dependencias=dados.get("dependencias", {}),
            validar_dependencias=validar_dependencias,
            **atributos_extras,
        )

EquipamentoFactory = AtivoFactory
