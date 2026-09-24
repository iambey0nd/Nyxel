import importlib
import os

class AgentHost:
    def __init__(self):
        self.plugins = {}

    def load_plugins(self):
        """Dynamically find and load all plugins in the /plugins folder"""
        plugin_files = [f[:-3] for f in os.listdir('plugins') if f.endswith('.py') and f != '__init__.py']
        
        for p in plugin_files:
            module = importlib.import_module(f'plugins.{p}')
            # Look for classes that end in 'Stuffer' or 'Attack'
            for attr in dir(module):
                cls = getattr(module, attr)
                if isinstance(cls, type) and attr != "BaseAttackPlugin":
                    self.plugins[p] = cls
        print(f"[*] Loaded {len(self.plugins)} attack modules: {list(self.plugins.keys())}")

    async def execute_task(self, plugin_name, config, data):
        if plugin_name not in self.plugins:
            print(f"[-] Error: Plugin {plugin_name} not found.")
            return
        
        # Instantiate the plugin class
        plugin_instance = self.plugins[plugin_name](config)
        return await plugin_instance.run(data)