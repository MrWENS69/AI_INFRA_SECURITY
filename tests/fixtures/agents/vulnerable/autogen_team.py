"""AutoGen 0.2 style agents and an AutoGen 0.4 executor (test fixture, never run)."""
import autogen
from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor

executor = autogen.UserProxyAgent(
    "executor",
    human_input_mode="NEVER",
    code_execution_config={"work_dir": "coding", "use_docker": False},
)
local = LocalCommandLineCodeExecutor(work_dir="coding")
