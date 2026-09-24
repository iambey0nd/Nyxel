import random

class FingerprintManager:
    """
    Industrial Fingerprint Generator.
    Ensures all hardware attributes are present to avoid KeyErrors in the plugins.
    """
    @staticmethod
    def get_random_profile():
        # 1. Select a realistic resolution
        res = random.choice([
            {"w": 1920, "h": 1080}, 
            {"w": 1440, "h": 900}, 
            {"w": 1536, "h": 864}
        ])
        
        # 2. Add 'Canvas Noise' to beat graphic fingerprinting (Pillar 4)
        canvas_noise = random.uniform(0.00001, 0.001)

        # 3. Build the COMPLETE profile required by Playwright
        return {
            "viewport": {"width": res["w"], "height": res["h"]},
            "screen": {"width": res["w"], "height": res["h"]},
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
            "device_scale_factor": random.choice([1, 2]), # THE MISSING KEY
            "device_memory": random.choice([8, 16, 32]), 
            "hardware_concurrency": random.choice([4, 8, 12, 16]),
            "canvas_noise": canvas_noise,
            "platform": random.choice(["Win32", "MacIntel"]),
            "locale": "en-US",
            "timezone": "America/New_York"
        }