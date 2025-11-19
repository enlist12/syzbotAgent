import time
import json
from pathlib import Path
import random

from bs4 import BeautifulSoup
import requests
from tqdm import tqdm
import os

import undetected_chromedriver as uc
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.common.by import By

import argparse
import yaml

arg = argparse.ArgumentParser(description="Syzbot Downloader")
arg.add_argument('--config', dest="config", type=str, default='config.yaml')
args = arg.parse_args()

config_path = Path(args.config)
if not config_path.exists():
    raise FileNotFoundError(f"Config file {config_path} does not exist.")

with open(config_path, 'r') as file:
        config = yaml.safe_load(file)

http = config.get('http_proxy', None)
https = config.get('https_proxy', None)
chrome = config.get('chrome_path', 'chrome')

#TODO: Show choice

proxies = {
    'http': http,
    'https': https,
}


DATA_PATH = 'data'


class SyzbotAgent:
    ROOT = 'https://syzkaller.appspot.com'

    def __init__(
            self, data_path: Path, category: str = 'upstream/fixed') -> None:
        """
        Init. Setup paths and category name.

        :param Path data_path: data root path
        :param str category: target syzbot category, default to 'upstream/fixed'
        """
        self.__category = category
        self.__cat_name = self.__category.replace('/', '_', -1)
        
        # Use undetected-chromedriver instead of regular selenium
        options = uc.ChromeOptions()
        # Additional options to avoid detection
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        options.add_argument('--disable-blink-features=AutomationControlled')
        options.add_argument('--disable-extensions')
        options.add_argument('--disable-plugins')
        options.add_argument('--disable-images')
        options.binary_location = chrome
        
        # Create undetected chrome driver
        self.driver = uc.Chrome(options=options)
        
        self.__title = "general protection fault"

        self.__data_path = data_path
        self.__bugs_path = self.__data_path/'bugs.json'

        self.__data_path.mkdir(parents=True, exist_ok=True)

        print(f"Initialized SyzbotAgent with cateogry {self.__category}")

    def get_bugs_page(self, update: bool = False) -> None:
        """
        Fetch bug webpage for CATEGORY, skipping if target webpage file already
        exists.

        :param bool update: force fetch bug webpage if True, default to False
        """
        bugs_page_path = self.__data_path/f'{self.__cat_name}.html'
        if not update and bugs_page_path.exists():
            return

        page = self.__get_page(f'{self.ROOT}/{self.__category}')
        with open(bugs_page_path, 'w') as page_file:
            page_file.write(page)

    def get_bugs_pages(self) -> None:
        """
        Fetch all bug webpages in the CATEGORY/bugs.json file, skipping those
        whose target webpage file already exists.

        :param bool update: force fetch all bug webpages if True
        """
        assert self.__bugs_path.exists()
        with open(self.__bugs_path, 'r') as bugs_file:
            bugs = json.loads(bugs_file.read())

        for _ in tqdm(range(len(bugs)), desc='Fetching bugs'):
            bug = bugs[_]
            
            filename = os.path.join(self.__data_path,"bug"+str(_)+".bug")
            
            # get info mutiple times
            if os.path.exists(filename):
                continue
            
            bug_page = self.__get_page(f"{self.ROOT}/bug?{bug['id']}")
            
            # extract crash report
            soup = BeautifulSoup(bug_page, 'html.parser')
            div = soup.find('div', {'id': 'crash_div'})
            pre = div.find_all('pre')[0]
            crash_report = pre.text
            
            title = bug['title']
            
            patch_page = self.__get_patch_page(bug['patch'])
            patch_page = self.__filter_patch(patch_page)
            
            with open(filename, 'w') as bug_file:
                bug_file.write(f"Title: {title}\n\n")
                bug_file.write("Crash Report:\n")
                bug_file.write(crash_report)
                bug_file.write("\n\nPatch:\n")
                bug_file.write(patch_page)

            self.__assert_page(bug_page, page_len=500)

    def parse_bugs_list(self, update: bool = False) -> None:
        """
        Parse CATEGORY bugs from fetched bug webpage, skipping those bugs that
        has no fixed commit link. Skip if parsed result file already exists.

        :param bool update: force recollect bugs if True, default to False
        """
        if not update and self.__bugs_path.exists():
            return

        bugs_page_path = self.__data_path/f"{self.__cat_name}.html"
        assert bugs_page_path.exists()

        with open(bugs_page_path, 'r') as page_file:
            page = page_file.read()
        soup = BeautifulSoup(page, 'html.parser')
        trs, bugs = soup.select('table.list_table > tbody > tr'), []
        for tr in trs:
            tds, bug = list(tr.find_all('td')), {}

            # For 'fixed' categories, all tr rows have all fixed columns. For
            # other categories, we have to filter out the instance rows in the
            # front.
            if 'fixed' in self.__cat_name:
                patch_span = tds[10].span
                if not patch_span or not patch_span.a:
                    continue
                bug['patch'] = patch_span.a['href']

            else:
                if len(tds) != 8:
                    continue

            title_a = tds[0].find('a')
            
            if self.__title not in title_a.text :
                continue
            
            bug['id'] = title_a['href'].split('?')[1]
            bug['title'] = title_a.text

            bugs.append(bug)

        with open(self.__bugs_path, 'w') as bugs_file:
            json.dump(bugs, bugs_file, indent=4, ensure_ascii=False)

    @staticmethod
    def __assert_page(page: str, page_len: int = 0) -> None:
        """
        Assert page is valid (not limited by throtteling). Use 'googlegroups' in
        throtteling message by default. If len is given, use page length.

            Note: page length is useful for display webpages, while length of
                artifacts can vary a lot.

        :param str page: webpage to assert
        :param int len: minimum page length for verify, default to 0
        """
        if page_len > 0:
            assert len(page) >= page_len
        else:
            assert 'googlegroups' not in page

        time.sleep(random.randint(5, 8))

    @staticmethod
    def __get_page(url: str, retry: int = 3) -> str:
        """
        Get webpage for url, retry at most several times.

        :param str url: webpage url to fetch
        :param int retry: retry times at most, default to 3
        :returns: webpage content in text
        :raises: raise error if failed all retry times
        """
        err = None
        for _ in range(retry):
            try:
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.3'
                    }
                resp = requests.get(url, proxies=proxies, headers=headers)
                return resp.text
            except Exception as e:
                err = e
                time.sleep(random.randint(5, 8))
        raise err
    
    @staticmethod
    def __filter_patch(page: str) -> str:
        soup = BeautifulSoup(page, 'html.parser')
        # extract patch content
        div = soup.find('div', {'class': 'commit-subject'})
        commit = div.text
        msg = soup.find('div', {'class': 'commit-msg'}).text
        # extract patch diff
        # TODO:Format diff
        patch = soup.find('table', {'class': 'diff'}).get_text("\n")
        """
        Reported-by: syzbot+1713b1aa266195b916c2@syzkaller.appspotmail.com
        Closes: https://syzkaller.appspot.com/bug?extid=1713b1aa266195b916c2
        Cc: stable@kernel.org
        Fixes: f7eaacbb4e54 ("ext4: convert free groups order lists to xarrays")
        Signed-off-by: Baokun Li <libaokun1@huawei.com>
        Reviewed-by: Zhang Yi <yi.zhang@huawei.com>
        Reviewed-by: Ritesh Harjani (IBM) <ritesh.list@gmail.com>
        Signed-off-by: Theodore Ts'o <tytso@mit.edu>
        """
        # Remove unwanted lines
        unwanted_lines = [
            'Reported-by:',
            'Closes:',
            'Cc:',
            'Fixes:',
            'Signed-off-by:',
            'Reviewed-by:',
            'Tested-by:',
            'Link:',
            'cc:',
            'Suggested-by:',
            'Acked-by:',
            'Message-Id:',
            'Reported-and-tested-by:',
            'Debugged-by:'
        ]
        
        for line in msg.splitlines():
            if any(line.strip().startswith(unwanted) for unwanted in unwanted_lines):
                msg = msg.replace(line + '\n', '')
        
        return commit + msg + patch
    
    def __get_patch_page(self, url: str, retry: int = 3) -> str:
        """
        Get patch page for url, retry at most several times using undetected-chromedriver.

        :param str url: patch url to fetch
        :param int retry: retry times at most, default to 3
        :returns: patch content in text
        :raises: raise error if failed all retry times
        """
        err = None
        for _ in range(retry):
            try:
                self.driver.get(url)
                #Simulate scrolling to load dynamic content if necessary
                # driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
                
                # Wait for the page to load
                wait = WebDriverWait(self.driver, 10)
                # You can uncomment and modify this based on the specific page elements
                wait.until(EC.presence_of_element_located((By.CLASS_NAME, 'commit-subject')))
                
                page = self.driver.page_source

                return page
            except Exception as e:
                err = e
                time.sleep(random.randint(2, 5))
        raise err
    
    def clean(self):
        # close driver and remove temp files
        self.driver.quit()
        os.remove(self.__bugs_path)
        os.remove(self.__data_path/f'{self.__cat_name}.html')
        


if __name__ == '__main__':
    print("Syzbot Downloader")

    category = 'upstream/fixed'
    sa = SyzbotAgent(Path(DATA_PATH), category)
    sa.get_bugs_page()
    sa.parse_bugs_list()
    sa.get_bugs_pages()
    sa.clean()
    print("Done.")
    
