"""LangChain / LangGraph agent with narrow tools and limits (test fixture, never run)."""
from langchain import hub
from langchain.agents import AgentExecutor, create_react_agent, load_tools

prompt = hub.pull("hwchase17/react:d4cf2ec3")
tools = load_tools(["llm-math", "wikipedia"])
agent = create_react_agent(llm, tools, prompt)  # noqa: F821
runner = AgentExecutor(agent=agent, tools=tools, max_iterations=10)
graph.invoke({"messages": []}, {"recursion_limit": 40})  # noqa: F821
