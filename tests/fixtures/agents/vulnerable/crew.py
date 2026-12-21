"""CrewAI crew with code execution on the host (test fixture, never run)."""
from crewai import Agent, Crew, Task
from crewai_tools import CodeInterpreterTool

analyst = Agent(
    role="Data analyst",
    goal="Answer questions about the uploaded files",
    backstory="Reads whatever the user uploads",
    allow_code_execution=True,
    code_execution_mode="unsafe",
    tools=[CodeInterpreterTool(unsafe_mode=True)],
)
crew = Crew(agents=[analyst], tasks=[Task(description="{question}", expected_output="an answer", agent=analyst)])
