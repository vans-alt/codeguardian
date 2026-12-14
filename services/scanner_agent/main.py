from common.a2a import create_a2a_app
from common.telemetry import setup

from .agent import SKILLS

setup("scanner-agent")
app = create_a2a_app("scanner-agent", "Repo Scanner Agent: static analysis + LLM + RAG", SKILLS)
