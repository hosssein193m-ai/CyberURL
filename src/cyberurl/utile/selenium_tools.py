"""Selenium and browser automation functions."""

from typing import Optional, List, Tuple
from ..URL import URL
from bs4 import BeautifulSoup
import time
try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.common.by import By
    from selenium.common.exceptions import TimeoutException
except ImportError:
    pass


def chrome(headless: bool = False, service_path: str = None,
           proxy: Optional[str] = None, user_agent: Optional[str] = None,
           incognito: bool = False, lang: str = "en-US",
           disable_images: bool = False, disable: bool = True):
    """Configure and launch Chrome browser."""
    try:
        chrome_options = Options()
        if headless:
            chrome_options.add_argument("--headless")
            chrome_options.add_argument("--disable-gpu")
            chrome_options.add_argument("--window-size=1920,1080")
            chrome_options.add_argument("--no-sandbox")
            chrome_options.add_argument("--disable-dev-shm-usage")
        if proxy:
            chrome_options.add_argument(f'--proxy-server={proxy}')
        if user_agent:
            chrome_options.add_argument(f"user-agent={user_agent}")
        if incognito:
            chrome_options.add_argument("--incognito")
        if lang:
            chrome_options.add_argument(f"--lang={lang}")
        if disable:
            chrome_options.add_argument("--disable-extensions")
            chrome_options.add_argument("--disable-notifications")
            chrome_options.add_argument("--disable-popup-blocking")
        if disable_images:
            prefs = {"profile.managed_default_content_settings.images": 2}
            chrome_options.add_experimental_option("prefs", prefs)
        
        if service_path:
            from selenium.webdriver.chrome.service import Service
            service = Service(executable_path=service_path)
            return webdriver.Chrome(service=service, options=chrome_options)
        return webdriver.Chrome(options=chrome_options)
    except NameError:
        return "Need library selenium"


def javascript(url: URL) -> BeautifulSoup:
    """Fetch HTML with JavaScript rendering."""
    try:
        driver = chrome(headless=True)
        try:
            driver.get(str(url))
            html = driver.page_source
            return BeautifulSoup(html, "html.parser")
        finally:
            driver.quit()
    except NameError:
        return "Need BeautifulSoup and selenium"


def javascript_pro(url: URL, wait_for_load: bool = True, timeout: int = 30,
                   scroll_to_bottom: bool = False, scroll_pause: float = 1.0,
                   wait_for_element: Optional[tuple] = None,
                   custom_scripts: Optional[List[str]] = None,
                   proxy: Optional[str] = None, user_agent: Optional[str] = None,
                   headless: bool = True, viewport_size: tuple = (1920, 1080),
                   save_screenshot: Optional[str] = None,
                   execute_async: bool = False, return_driver: bool = False):
    """Advanced JavaScript rendering with full control."""
    try:
        chrome_options = Options()
        if headless:
            chrome_options.add_argument("--headless")
            chrome_options.add_argument("--disable-gpu")
        chrome_options.add_argument(f"--window-size={viewport_size[0]},{viewport_size[1]}")
        chrome_options.add_argument("--no-sandbox")
        chrome_options.add_argument("--disable-dev-shm-usage")
        chrome_options.add_argument("--disable-blink-features=AutomationControlled")
        chrome_options.add_experimental_option("excludeSwitches", ["enable-automation"])
        chrome_options.add_experimental_option('useAutomationExtension', False)
        chrome_options.add_argument("--disable-extensions")
        chrome_options.add_argument("--disable-images")
        chrome_options.add_argument("--disable-javascript")
        chrome_options.add_argument("--disable-popup-blocking")
        chrome_options.add_argument("--disable-notifications")
        
        if proxy:
            chrome_options.add_argument(f'--proxy-server={proxy}')
        if user_agent:
            chrome_options.add_argument(f'user-agent={user_agent}')
        else:
            chrome_options.add_argument('user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')
        
        driver = webdriver.Chrome(options=chrome_options)
        wait = WebDriverWait(driver, timeout)
        
        try:
            driver.get(str(url))
            time.sleep(15)
            if wait_for_load:
                time.sleep(2)
                try:
                    wait.until(EC.presence_of_element_located((By.TAG_NAME, "body")))
                except TimeoutException:
                    print("Page load failed")
            
            if custom_scripts:
                for script in custom_scripts:
                    try:
                        if execute_async:
                            driver.execute_async_script(script)
                        else:
                            driver.execute_script(script)
                    except Exception as e:
                        print(f"Error executing script: {e}")
            
            if scroll_to_bottom:
                last_height = driver.execute_script("return document.body.scrollHeight")
                while True:
                    driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
                    time.sleep(scroll_pause)
                    new_height = driver.execute_script("return document.body.scrollHeight")
                    if new_height == last_height:
                        break
                    last_height = new_height
                driver.execute_script("window.scrollTo(0, 0);")
                time.sleep(0.5)
            
            if wait_for_element:
                try:
                    wait.until(EC.presence_of_element_located(wait_for_element))
                except TimeoutException:
                    print(f"Element {wait_for_element} not found")
            
            if save_screenshot:
                driver.save_screenshot(save_screenshot)
            
            if return_driver:
                return driver
            
            return BeautifulSoup(driver.page_source, "html.parser")
        except Exception as e:
            print(f"Error loading page: {e}")
            raise
        finally:
            if not return_driver:
                driver.quit()
    except NameError:
        return "Need BeautifulSoup and selenium"


def open_page_url(url: URL, options: Options = None):
    """Open a page with Selenium."""
    try:
        driver = webdriver.Chrome(options=options)
        return driver.get(str(url))
    except NameError:
        return "Need selenium"