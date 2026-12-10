import os, requests
BASE_URL = 'https://api.example.com'
def ping_cfg_param(config_url):
    return requests.get(config_url)
def ping_cfg(config):
    a = requests.get(config.health_url)
    b = requests.get(os.getenv('METRICS_URL', 'https://api.example.com/metrics'))
    c = requests.get(f'{BASE_URL}/status')
    return a, b, c
class ApiClient:
    def __init__(self, base_url):
        self.base_url = base_url
    def ping(self):
        return requests.get(f'{self.base_url}/ping')
def boot():
    return ApiClient('https://api.example.com').ping()
