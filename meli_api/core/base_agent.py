from abc import ABC, abstractmethod


class BaseAgent(ABC):
    agent_name: str
    agent_version: str

    @abstractmethod
    def process(self, state: dict) -> dict:
        """Ejecuta la lógica del agente sobre el estado del grafo."""
