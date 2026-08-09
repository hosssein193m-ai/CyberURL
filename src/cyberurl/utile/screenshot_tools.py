"""Screenshot functions."""

from ..URL import URL

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from webdriver_manager.chrome import ChromeDriverManager
except ImportError:
    pass


def screenshot_url(url: URL, filename: str = "screenshot.png", 
                   width: int = 1280, height: int = 720):
    """
    Take screenshot of a URL.
    
    Requires: pip install selenium webdriver-manager
    """
    try:
        options = Options()
        options.add_argument("--headless")
        options.add_argument(f"--window-size={width},{height}")
        
        driver = webdriver.Chrome(ChromeDriverManager().install(), options=options)
        driver.get(str(url))
        driver.save_screenshot(filename)
        driver.quit()
        return filename
    except (ImportError, NameError):
        return "Screenshot requires selenium and webdriver-manager"


def screenshot_url_with_selenium(url: URL, driver=None, filename: str = "screenshot.png"):
    """
    Take screenshot using existing Selenium driver.
    
    Args:
        url: URL to screenshot
        driver: Existing Selenium driver (if None, creates new)
        filename: Output filename
    """
    if driver is None:
        return screenshot_url(url, filename)
    
    driver.get(str(url))
    driver.save_screenshot(filename)
    return filename