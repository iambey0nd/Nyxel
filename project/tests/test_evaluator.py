import pytest
from bot_evaluator.evaluator import BotDetectionEvaluator

@pytest.mark.asyncio
async def test_evaluator_initialization():
    evaluator = BotDetectionEvaluator(humanized_runs=0, run_humanized=False)
    assert evaluator.humanized_runs == 0
    assert evaluator.run_humanized is False
    assert evaluator.timeout == 12.0

# More comprehensive mocking of httpx can be added here
