from common.a2a import create_a2a_app
from common.telemetry import setup

from .agent import SKILLS

setup("validator-agent")
app = create_a2a_app("validator-agent", "Code Validation Agent: removes false positives", SKILLS)
