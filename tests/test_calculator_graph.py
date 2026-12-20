"""Offline tests: a scripted fake model drives the real graph, no API key needed."""

from langchain.messages import AIMessage, HumanMessage
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel

from calculator import build_graph


class FakeToolModel(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):  # the fake ignores tool schemas
        return self


def _run(script, query):
    model = FakeToolModel(messages=iter(script))
    return build_graph(model).invoke({"messages": [HumanMessage(content=query)]})


def test_tool_roundtrip():
    call = AIMessage(content="", tool_calls=[{"name": "add", "args": {"a": 3, "b": 4}, "id": "1"}])
    out = _run([call, AIMessage(content="The answer is 7.")], "Add 3 and 4.")
    assert out["messages"][2].content == "7"  # tool result
    assert out["messages"][-1].content == "The answer is 7."
    assert out["llm_calls"] == 2


def test_tool_error_is_returned_to_model_not_raised():
    call = AIMessage(
        content="",
        tool_calls=[{"name": "divide", "args": {"a": 1, "b": 0}, "id": "1"}],
    )
    out = _run([call, AIMessage(content="Cannot divide by zero.")], "1 / 0")
    assert out["messages"][2].status == "error"
    assert "ZeroDivisionError" in out["messages"][2].content
