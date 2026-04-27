#!/usr/bin/env python3
"""
敏感资源探测工具 - 用于发现Web站点上可能存在的备份文件、管理后台、源码压缩包等敏感资源
"""

import argparse
import concurrent.futures
import os
import sys
import time
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


class SensitiveResourceScanner:
    def __init__(self, target_url, wordlist_path, suffixes=None, threads=10, timeout=10, verify_ssl=True):
        self.target_url = target_url.rstrip('/') + '/'
        self.wordlist_path = wordlist_path
        self.suffixes = suffixes or []
        self.threads = threads
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        
        self.found_resources = []
        self.baseline_response = None
        self.session = self._create_session()
        
    def _create_session(self):
        session = requests.Session()
        retry = Retry(
            total=2,
            backoff_factor=0.5,
            status_forcelist=[500, 502, 503, 504]
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        return session
    
    def _get_baseline(self):
        non_existent_path = '/this_path_should_not_exist_1234567890'
        url = urljoin(self.target_url, non_existent_path.lstrip('/'))
        
        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=False
            )
            self.baseline_response = {
                'status_code': response.status_code,
                'content_length': len(response.content),
                'headers': dict(response.headers)
            }
            print(f"[*] 基线响应: 状态码={self.baseline_response['status_code']}, 长度={self.baseline_response['content_length']}")
            return True
        except requests.exceptions.RequestException as e:
            print(f"[!] 无法获取基线响应: {e}")
            return False
    
    def _is_false_positive(self, response):
        if self.baseline_response is None:
            return False
        
        same_status = response.status_code == self.baseline_response['status_code']
        length_match = abs(len(response.content) - self.baseline_response['content_length']) < 50
        
        if same_status and length_match:
            return True
        
        return False
    
    def _probe_path(self, path):
        full_url = urljoin(self.target_url, path.lstrip('/'))
        
        try:
            response = self.session.get(
                full_url,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=False
            )
            
            status_code = response.status_code
            content_length = len(response.content)
            
            interesting_codes = [200, 201, 204, 301, 302, 307, 401, 403]
            
            if status_code in interesting_codes:
                if self._is_false_positive(response):
                    return None
                
                resource_info = {
                    'url': full_url,
                    'path': path,
                    'status_code': status_code,
                    'content_length': content_length,
                    'content_type': response.headers.get('Content-Type', '')
                }
                
                return resource_info
            
            return None
                
        except requests.exceptions.RequestException:
            return None
    
    def load_wordlist(self):
        if not os.path.exists(self.wordlist_path):
            print(f"[!] 字典文件不存在: {self.wordlist_path}")
            return []
        
        paths = []
        with open(self.wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    paths.append(line)
        
        return paths
    
    def generate_suffix_combinations(self, paths):
        extended_paths = list(paths)
        
        for path in paths:
            for suffix in self.suffixes:
                if suffix.startswith('.'):
                    new_path = path + suffix
                else:
                    new_path = path.rstrip('/') + '/' + suffix
                
                if new_path not in extended_paths:
                    extended_paths.append(new_path)
        
        return extended_paths
    
    def scan(self):
        print("[*] 开始敏感资源探测...")
        print(f"[*] 目标URL: {self.target_url}")
        print(f"[*] 字典文件: {self.wordlist_path}")
        print(f"[*] 线程数: {self.threads}")
        print(f"[*] 超时时间: {self.timeout}秒")
        
        if not self._get_baseline():
            print("[!] 无法建立与目标的连接")
            return []
        
        paths = self.load_wordlist()
        print(f"[*] 加载了 {len(paths)} 个路径")
        
        if self.suffixes:
            paths = self.generate_suffix_combinations(paths)
            print(f"[*] 追加后缀后共 {len(paths)} 个探测路径")
        
        found = []
        total = len(paths)
        completed = 0
        start_time = time.time()
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_path = {
                executor.submit(self._probe_path, path): path 
                for path in paths
            }
            
            for future in concurrent.futures.as_completed(future_to_path):
                completed += 1
                path = future_to_path[future]
                
                try:
                    result = future.result()
                    if result:
                        found.append(result)
                        status = f"[+] 发现: {result['path']} (状态码: {result['status_code']}, 长度: {result['content_length']})"
                        print(status)
                except Exception as e:
                    pass
                
                if completed % 100 == 0 or completed == total:
                    elapsed = time.time() - start_time
                    rate = completed / elapsed if elapsed > 0 else 0
                    print(f"[*] 进度: {completed}/{total} ({completed*100/total:.1f}%) - 速度: {rate:.1f} 请求/秒")
        
        self.found_resources = found
        
        elapsed_time = time.time() - start_time
        print(f"\n[*] 扫描完成，耗时: {elapsed_time:.2f} 秒")
        print(f"[*] 共发现 {len(found)} 个疑似敏感资源")
        
        return found
    
    def export_results(self, output_file=None):
        if not self.found_resources:
            print("[*] 没有发现敏感资源")
            return
        
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write("发现的敏感资源:\n")
                f.write("=" * 80 + "\n\n")
                
                for resource in self.found_resources:
                    f.write(f"URL: {resource['url']}\n")
                    f.write(f"路径: {resource['path']}\n")
                    f.write(f"状态码: {resource['status_code']}\n")
                    f.write(f"内容长度: {resource['content_length']}\n")
                    f.write(f"内容类型: {resource['content_type']}\n")
                    f.write("-" * 40 + "\n\n")
            
            print(f"[*] 结果已保存到: {output_file}")
        
        return self.found_resources


def load_task_config(config_file='task-conf.json'):
    import json
    if os.path.exists(config_file):
        with open(config_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    return None


def main():
    parser = argparse.ArgumentParser(
        description='Web敏感资源探测工具 - 用于发现备份文件、管理后台、源码压缩包等敏感资源'
    )
    
    parser.add_argument('-u', '--url', '--targets', required=True, help='目标URL')
    parser.add_argument('-w', '--wordlist', required=True, help='字典文件路径')
    parser.add_argument('-s', '--suffixes', nargs='*', default=[], help='追加的后缀列表 (如 .bak .zip ~)')
    parser.add_argument('-t', '--threads', type=int, default=10, help='并发线程数 (默认: 10)')
    parser.add_argument('-o', '--timeout', type=int, default=10, help='请求超时时间(秒) (默认: 10)')
    parser.add_argument('--output', help='结果输出文件路径')
    parser.add_argument('--no-ssl-verify', action='store_true', help='禁用SSL证书验证')
    
    args = parser.parse_args()
    
    scanner = SensitiveResourceScanner(
        target_url=args.url,
        wordlist_path=args.wordlist,
        suffixes=args.suffixes,
        threads=args.threads,
        timeout=args.timeout,
        verify_ssl=not args.no_ssl_verify
    )
    
    found = scanner.scan()
    
    if args.output:
        scanner.export_results(args.output)
    else:
        if found:
            print("\n" + "=" * 80)
            print("扫描结果汇总:")
            print("=" * 80)
            
            for resource in found:
                print(f"\n[+] {resource['url']}")
                print(f"    状态码: {resource['status_code']}")
                print(f"    内容长度: {resource['content_length']}")
                print(f"    内容类型: {resource['content_type']}")
        else:
            print("\n[*] 未发现敏感资源")
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
