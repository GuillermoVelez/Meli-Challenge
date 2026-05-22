from meli_api.core.base_agent import BaseAgent
from meli_api.services.persistence_service import PersistenceService


class PersistenceAgent(BaseAgent):
    agent_name    = "persistence_agent"
    agent_version = "1.0.0"

    def __init__(self):
        self.service = PersistenceService()

    def process(self, state: dict) -> dict:
        return self.service.process(state)
