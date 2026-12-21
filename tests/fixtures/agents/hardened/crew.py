"""CrewAI crew with code execution in Docker (test fixture, never run)."""
from crewai import Agent

analyst = Agent(role="Data analyst", goal="Answer", backstory="Careful",
                allow_code_execution=True, code_execution_mode="safe")
