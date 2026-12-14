from common.a2a import create_a2a_app
from common.telemetry import setup

from .agent import SKILLS

setup("report-validator-agent")
app = create_a2a_app("report-validator-agent", "Report Validation Agent: evidence, consistency, no hallucinations", SKILLS)
