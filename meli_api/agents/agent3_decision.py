from meli_api.core.base_agent import BaseAgent
from meli_api.services.decision_service import DecisionService


class DecisionAgent(BaseAgent):
    agent_name    = "decision_agent"
    agent_version = "1.0.0"

    def __init__(self):
        self.service = DecisionService()

    def validate_input(self, state: dict) -> bool:
        return self.service.validate_input(state)

    def process(self, state: dict) -> dict:
        return self.service.process(state)
