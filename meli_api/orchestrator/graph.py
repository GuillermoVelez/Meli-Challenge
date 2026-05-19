import time
from typing import Optional

from langgraph.graph import END, StateGraph
from typing_extensions import TypedDict

from meli_api.agents.agent1_quality   import DataQualityAgent
from meli_api.agents.agent2_detection import DetectionAgent
from meli_api.agents.agent3_decision  import DecisionAgent
from meli_api.agents.agent4_report    import ReportAgent
from meli_api.agents.agent5_persistence import PersistenceAgent

# ---------------------------------------------------------------------------
# Estado compartido: la libreta que todos los agentes leen y completan
# ---------------------------------------------------------------------------

class AgentState(TypedDict, total=False):
    logs:               list   # logs originales que llegan de la API
    logs_clean:         list   # después del Agente 1 (calidad)
    logs_detected:      list   # después del Agente 2 (detección)
    logs_final:         list   # después del Agente 3 (decisión)
    logs_report:        list   # después del Agente 4 (reporte)
    quality_report:     dict
    detection_summary:  dict
    decision_summary:   dict
    persisted:          bool
    persisted_count:    int
    persistence_error:  Optional[str]
    processing_start:   float


# ---------------------------------------------------------------------------
# Agentes instanciados una sola vez — viven mientras vive el proceso
# ---------------------------------------------------------------------------

agent1 = DataQualityAgent()
agent2 = DetectionAgent()
agent3 = DecisionAgent()
agent4 = ReportAgent()
agent5 = PersistenceAgent()


# ---------------------------------------------------------------------------
# Nodos del grafo — cada uno llama a su agente y devuelve solo lo que cambia
# ---------------------------------------------------------------------------

def nodo_calidad(state: AgentState) -> dict:
    return agent1.process(state)


def nodo_deteccion(state: AgentState) -> dict:
    return agent2.process(state)


def nodo_decision(state: AgentState) -> dict:
    return agent3.process(state)


def nodo_reporte(state: AgentState) -> dict:
    return agent4.process(state)


def nodo_persistencia(state: AgentState) -> dict:
    return agent5.process(state)


# ---------------------------------------------------------------------------
# Construcción y compilación del grafo
# ---------------------------------------------------------------------------

_builder = StateGraph(AgentState)

_builder.add_node("calidad",     nodo_calidad)
_builder.add_node("deteccion",   nodo_deteccion)
_builder.add_node("decision",    nodo_decision)
_builder.add_node("reporte",     nodo_reporte)
_builder.add_node("persistencia", nodo_persistencia)

_builder.set_entry_point("calidad")
_builder.add_edge("calidad",     "deteccion")
_builder.add_edge("deteccion",   "decision")
_builder.add_edge("decision",    "reporte")
_builder.add_edge("reporte",     "persistencia")
_builder.add_edge("persistencia", END)

pipeline = _builder.compile()


# ---------------------------------------------------------------------------
# Punto de entrada público — lo llama la API
# ---------------------------------------------------------------------------

def run(logs: list) -> dict:
    initial_state: AgentState = {
        "logs":             logs,
        "processing_start": time.time(),
    }
    return pipeline.invoke(initial_state)
