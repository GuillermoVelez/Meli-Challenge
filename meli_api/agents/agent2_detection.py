from meli_api.core.base_agent import BaseAgent
from meli_api.services.detection_service import DetectionService


class DetectionAgent(BaseAgent):
    agent_name    = "detection_agent"
    agent_version = "1.0.0"

    def __init__(self):
        self.service = DetectionService()

    def validate_input(self, state: dict) -> bool:
        return self.service.validate_input(state)

    def process(self, state: dict) -> dict:
        return self.service.process(state)
