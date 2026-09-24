from abc import ABC, abstractmethod

class BaseAttackPlugin(ABC):
    """
    Industrial Base Class for all Attack Modules.
    Ensures every plugin has a standardized way to start, stop, and report.
    """
    def __init__(self, name, config):
        self.name = name
        self.config = config
        self.is_running = False
        self.results = []

    @abstractmethod
    async def run(self, data_chunk):
        """Logic for the specific attack (e.g., Credential Stuffing)"""
        pass

    @abstractmethod
    def get_status(self):
        """Returns real-time metrics for the Controller dashboard"""
        pass