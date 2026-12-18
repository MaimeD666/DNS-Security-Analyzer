import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from test_integration import StandTests


LABELS = {
    "test_dns_capture": "DNS · разбор и фильтрация пакетов",
    "test_traffic_generator": "Генератор · сценарии и скорость",
    "test_feature_extraction": "Окна · группировка и четыре признака",
    "test_dataset": "Датасет · разделение выборок",
    "test_neural_network": "Модель V2 · классификация и порог",
    "test_web_api": "API · управление сеансом",
    "test_live": "LIVE · два окна в сети Docker",
    "test_replay": "REPLAY · учебная запись",
}


class StandResult(unittest.TextTestResult):
    def getDescription(self, test):
        name = test.id().split(".")[-1]
        return LABELS.get(name, test.id()).ljust(38)

    def addSuccess(self, test):
        if hasattr(test, "summary"):
            self.stream.write(f"{test.summary}  ")
        super().addSuccess(test)


if __name__ == "__main__":
    StandTests.url = "http://127.0.0.1:8000"
    modules = sorted(path.stem for path in (ROOT / "tests").glob("test_*.py"))
    modules.remove("test_integration")
    suite = unittest.defaultTestLoader.loadTestsFromNames([*modules, "test_integration"])
    runner = unittest.TextTestRunner(verbosity=2, resultclass=StandResult)
    result = runner.run(suite)
    if not result.wasSuccessful() or result.skipped:
        sys.exit(1)
