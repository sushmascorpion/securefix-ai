"""Future contracts only. No providers or tools are registered."""
from typing import Protocol
from .models import Finding, Recommendation


class RecommendationProvider(Protocol):
    def recommend(self, item: Finding) -> Recommendation: ...


class LLMProvider(Protocol):
    def generate(self, context: str) -> str: ...


class KnowledgeRetriever(Protocol):
    def retrieve(self, query: str) -> list[dict]: ...


class ToolExecutor(Protocol):
    def execute(self, tool: str, approved_inputs: dict) -> dict: ...


class Agent(Protocol):
    def propose(self, item: Finding) -> dict: ...


class WorkflowOrchestrator(Protocol):
    def plan(self, agents: list[Agent], item: Finding) -> list[dict]: ...
