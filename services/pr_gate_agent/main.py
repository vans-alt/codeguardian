from common.a2a import create_a2a_app
from common.telemetry import setup

from .agent import SKILLS

setup("pr-gate-agent")
app = create_a2a_app("pr-gate-agent", "PR Gate Agent: deterministic approve or block", SKILLS)
