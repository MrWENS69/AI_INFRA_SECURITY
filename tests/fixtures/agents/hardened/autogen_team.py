"""AutoGen agents with Docker and a human (test fixture, never run)."""
import autogen
from autogen_ext.code_executors.docker import DockerCommandLineCodeExecutor

executor = autogen.UserProxyAgent(
    "executor",
    human_input_mode="ALWAYS",
    code_execution_config={"work_dir": "coding", "use_docker": True},
)
assistant = autogen.AssistantAgent("assistant", human_input_mode="NEVER", code_execution_config=False)
docker = DockerCommandLineCodeExecutor(work_dir="coding")
