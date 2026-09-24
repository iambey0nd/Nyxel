import asyncio
import aiohttp

class CaptchaSolver:
    """
    Industrial CAPTCHA Solver Wrapper.
    Connects to 2Captcha / Anti-Captcha services to bypass bot detection.
    """
    def __init__(self, api_key):
        self.api_key = api_key
        self.service_url = "http://2captcha.com/in.php"
        self.result_url = "http://2captcha.com/res.php"

    async def solve_recaptcha(self, site_key, page_url):
        """
        Sends a ReCaptcha V2 task to the solver service.
        """
        if not self.api_key or self.api_key == "YOUR_API_KEY":
            return None # Skip if no key provided

        print(f"[*] Solving CAPTCHA for {page_url}...")
        
        async with aiohttp.ClientSession() as session:
            # 1. Submit the CAPTCHA to the service
            params = {
                'key': self.api_key,
                'method': 'userrecaptcha',
                'googlekey': site_key,
                'pageurl': page_url,
                'json': 1
            }
            
            async with session.get(self.service_url, params=params) as resp:
                data = await resp.json()
                if data.get('status') != 1:
                    print(f"[-] Solver Error: {data.get('request')}")
                    return None
                request_id = data.get('request')

            # 2. Poll for the result (CAPTCHAs take 20-40 seconds to solve)
            for _ in range(20): # Try for 100 seconds
                await asyncio.sleep(5)
                poll_params = {
                    'key': self.api_key,
                    'action': 'get',
                    'id': request_id,
                    'json': 1
                }
                async with session.get(self.result_url, params=poll_params) as resp:
                    res_data = await resp.json()
                    if res_data.get('status') == 1:
                        print("[+] CAPTCHA Solved Successfully!")
                        return res_data.get('request') # This is the token
                    
                    if res_data.get('request') != 'CAPCHA_NOT_READY':
                        break
            
            return None