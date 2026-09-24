import asyncio
from modules.bot_evaluator.evaluator import BotDetectionEvaluator

async def main():
    evaluator = BotDetectionEvaluator(timeout=12.0, humanized_runs=1, headless=True, verbose=False)
    report = await evaluator._evaluate_async("http://localhost:8080/login.php")
    print(report)

if __name__ == "__main__":
    asyncio.run(main())
