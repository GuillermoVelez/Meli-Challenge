from meli_api.core.base_agent import BaseAgent
from meli_api.services.quality_service import QualityService


class DataQualityAgent(BaseAgent):
    agent_name    = "data_quality_agent"
    agent_version = "2.0.0"

    def __init__(self):
        self.service = QualityService()

    def validate_input(self, state: dict) -> bool:
        return self.service.validate_input(state)

    def process(self, state: dict) -> dict:
        return self.service.process(state)
