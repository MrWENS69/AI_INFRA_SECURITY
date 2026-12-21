"""LangChain / LangGraph agent with a shell and no limits (test fixture, never run)."""
from langchain import hub
from langchain.agents import AgentExecutor, create_react_agent, load_tools
from langchain_community.tools import ShellTool
from langchain_experimental.tools import PythonREPLTool

prompt = hub.pull("hwchase17/react")
tools = [ShellTool(), PythonREPLTool()] + load_tools(["terminal", "llm-math"])
agent = create_react_agent(llm, tools, prompt)  # noqa: F821
runner = AgentExecutor(agent=agent, tools=tools, max_iterations=None)
chain = create_sql_agent(llm, db=db, allow_dangerous_code=True)  # noqa: F821
graph.invoke({"messages": []}, {"recursion_limit": 5000})  # noqa: F821
