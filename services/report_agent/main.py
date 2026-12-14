from common.a2a import create_a2a_app
from common.telemetry import setup

from .agent import SKILLS

setup("report-agent")
app = create_a2a_app("report-agent", "Report Generator Agent: HTML, PDF and JSON reports", SKILLS)
