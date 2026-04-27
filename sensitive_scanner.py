#!/usr/bin/env python3
"""
敏感资源探测工具 - 用于发现Web站点上可能残存的备份文件、管理后台、源码压缩包等敏感资源
改进版：修复速度计时、误报统计、请求确认
"""

import argparse
import concurrent.futures
import hashlib
import os
import sys
import time
import threading
from collections import OrderedDict
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


class SensitiveResourceScanner:
    def __init__(self, target_url, wordlist_path, suffixes=None, threads=10, timeout=10, 
                 verify_ssl=True, follow_redirects=True, sensitive_paths_file=None,
                 debug=False):
        self.target_url = target_url.rstrip('/') + '/'
        self.wordlist_path = wordlist_path
        self.suffixes = suffixes or []
        self.threads = threads
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.follow_redirects = follow_redirects
        self.sensitive_paths_file = sensitive_paths_file
        self.debug = debug
        
        self.found_resources = OrderedDict()
        self.false_positives = []
        self.baseline_response = None
        self.session = self._create_session()
        self.sensitive_paths = self._load_sensitive_paths()
        
        self._first_request_time = None
        self._request_count = 0
        self._request_lock = threading.Lock()
        self._all_requested_paths = set()
        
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
    
    def _load_sensitive_paths(self):
        if not self.sensitive_paths_file or not os.path.exists(self.sensitive_paths_file):
            return []
        
        paths = []
        with open(self.sensitive_paths_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    normalized = self._normalize_path(line)
                    if normalized:
                        paths.append(normalized)
        
        return list(OrderedDict.fromkeys(paths))
    
    def _normalize_path(self, path):
        if not path:
            return None
        
        path = path.strip()
        if not path.startswith('/'):
            path = '/' + path
        
        while '//' in path:
            path = path.replace('//', '/')
        
        if len(path) > 1 and path.endswith('/'):
            path = path.rstrip('/')
        
        return path
    
    def _get_baseline(self):
        non_existent_paths = [
            '/this_path_should_not_exist_1234567890',
            '/non_existent_path_random_abcdef',
            '/404_test_page_xyz'
        ]
        
        baseline_responses = []
        
        for test_path in non_existent_paths:
            url = urljoin(self.target_url, test_path.lstrip('/'))
            
            try:
                response = self.session.get(
                    url,
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                    allow_redirects=self.follow_redirects
                )
                
                content_lower = response.text.lower()
                is_404_page = (
                    response.status_code == 404 or
                    '404' in content_lower or
                    'not found' in content_lower or
                    '页面不存在' in response.text or
                    '无法找到' in response.text
                )
                
                if is_404_page:
                    baseline_responses.append({
                        'status_code': response.status_code,
                        'content_length': len(response.content),
                        'content_md5': hashlib.md5(response.content).hexdigest(),
                        'content_lower': content_lower[:500]
                    })
                
            except requests.exceptions.RequestException:
                continue
        
        if baseline_responses:
            self.baseline_response = baseline_responses[0]
            print(f"[*] 基线响应: 状态码={self.baseline_response['status_code']}, 长度={self.baseline_response['content_length']}")
            print(f"[*] 基线MD5: {self.baseline_response['content_md5']}")
            return True
        
        print("[!] 无法获取有效的基线响应")
        return False
    
    def _is_false_positive(self, response, path):
        if self.baseline_response is None:
            return False
        
        status_match = response.status_code == self.baseline_response['status_code']
        
        content_length = len(response.content)
        baseline_length = self.baseline_response['content_length']
        length_match = abs(content_length - baseline_length) < 100
        
        content_md5 = hashlib.md5(response.content).hexdigest()
        md5_match = content_md5 == self.baseline_response['content_md5']
        
        content_lower = response.text.lower()
        keyword_match = (
            '404' in content_lower or
            'not found' in content_lower or
            '页面不存在' in response.text or
            '无法找到' in response.text
        )
        
        is_false = False
        reason = ""
        
        if md5_match:
            is_false = True
            reason = "MD5匹配"
        elif status_match and length_match and keyword_match:
            is_false = True
            reason = "状态码+长度+关键词匹配"
        elif status_match and keyword_match:
            is_false = True
            reason = "状态码+关键词匹配"
        
        if is_false and self.debug:
            print(f"[DEBUG] 误报过滤: {path} - 原因: {reason}")
        
        return is_false
    
    def _record_request(self, path):
        with self._request_lock:
            if self._first_request_time is None:
                self._first_request_time = time.time()
            
            self._request_count += 1
            self._all_requested_paths.add(path)
            
            if self.debug:
                print(f"[DEBUG] 发送请求: {path} (总请求数: {self._request_count})")
    
    def _probe_path(self, path):
        normalized_path = self._normalize_path(path)
        if not normalized_path:
            return None
        
        self._record_request(normalized_path)
        
        url = urljoin(self.target_url, normalized_path.lstrip('/'))
        
        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=self.follow_redirects
            )
            
            status_code = response.status_code
            content_length = len(response.content)
            
            interesting_codes = [200, 201, 204, 301, 302, 303, 307, 308, 401, 403]
            
            if status_code not in interesting_codes:
                return None
            
            if self._is_false_positive(response, normalized_path):
                self.false_positives.append({
                    'path': normalized_path,
                    'status_code': status_code,
                    'content_length': content_length
                })
                return None
            
            final_url = response.url if self.follow_redirects else url
            redirect_chain = []
            if response.history:
                for hist_resp in response.history:
                    redirect_chain.append({
                        'url': hist_resp.url,
                        'status_code': hist_resp.status_code
                    })
            
            resource_info = {
                'url': final_url,
                'original_path': normalized_path,
                'status_code': status_code,
                'content_length': content_length,
                'content_type': response.headers.get('Content-Type', ''),
                'content_md5': hashlib.md5(response.content).hexdigest(),
                'redirect_chain': redirect_chain
            }
            
            return resource_info
                
        except requests.exceptions.RequestException as e:
            if self.debug:
                print(f"[DEBUG] 请求失败: {normalized_path} - {str(e)}")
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
                    normalized = self._normalize_path(line)
                    if normalized:
                        paths.append(normalized)
        
        unique_paths = list(OrderedDict.fromkeys(paths))
        print(f"[*] 加载了 {len(unique_paths)} 个唯一基础路径")
        return unique_paths
    
    def generate_suffix_combinations(self, paths):
        extended_paths = list(paths)
        
        for path in paths:
            for suffix in self.suffixes:
                suffix = suffix.strip()
                if not suffix:
                    continue
                
                if suffix.startswith('.'):
                    base_path = path
                    if base_path.endswith('/'):
                        base_path = base_path.rstrip('/')
                    new_path = base_path + suffix
                else:
                    new_path = path + suffix
                
                normalized = self._normalize_path(new_path)
                if normalized and normalized not in extended_paths:
                    extended_paths.append(normalized)
        
        unique_extended = list(OrderedDict.fromkeys(extended_paths))
        print(f"[*] 追加 {len(self.suffixes)} 个后缀后，新增 {len(unique_extended) - len(paths)} 个路径")
        print(f"[*] 总探测路径数: {len(unique_extended)}")
        return unique_extended
    
    def _compare_with_sensitive_paths(self, found_paths):
        if not self.sensitive_paths:
            return None
        
        normalized_found = set()
        for path in found_paths:
            normalized = self._normalize_path(path)
            if normalized:
                normalized_found.add(normalized)
        
        found_sensitive = []
        missing_sensitive = []
        
        for sensitive in self.sensitive_paths:
            normalized_sensitive = self._normalize_path(sensitive)
            if normalized_sensitive in normalized_found:
                found_sensitive.append(normalized_sensitive)
            else:
                missing_sensitive.append(normalized_sensitive)
        
        return {
            'total_sensitive': len(self.sensitive_paths),
            'found_count': len(found_sensitive),
            'missing_count': len(missing_sensitive),
            'found_paths': found_sensitive,
            'missing_paths': missing_sensitive,
            'percentage': (len(found_sensitive) / len(self.sensitive_paths) * 100) if self.sensitive_paths else 0
        }
    
    def scan(self):
        print("[*] 开始敏感资源探测...")
        print(f"[*] 目标URL: {self.target_url}")
        print(f"[*] 字典文件: {self.wordlist_path}")
        print(f"[*] 线程数: {self.threads}")
        print(f"[*] 超时时间: {self.timeout}秒")
        print(f"[*] 跟随重定向: {'是' if self.follow_redirects else '否'}")
        
        if self.sensitive_paths:
            print(f"[*] 敏感路径数量: {len(self.sensitive_paths)}")
        
        if not self._get_baseline():
            print("[!] 无法建立与目标的连接")
            return []
        
        paths = self.load_wordlist()
        
        if self.suffixes:
            paths = self.generate_suffix_combinations(paths)
        
        found_dict = OrderedDict()
        total = len(paths)
        completed = 0
        
        last_report_time = time.time()
        last_report_completed = 0
        
        print(f"[*] 开始发送请求...")
        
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
                        key = result['original_path']
                        if key not in found_dict:
                            found_dict[key] = result
                            status = f"[+] 发现: {result['original_path']} (状态码: {result['status_code']}, 长度: {result['content_length']})"
                            if result['redirect_chain']:
                                status += f" [重定向{len(result['redirect_chain'])}次]"
                            print(status)
                except Exception as e:
                    if self.debug:
                        print(f"[DEBUG] 任务异常: {path} - {str(e)}")
                
                current_time = time.time()
                elapsed_since_last_report = current_time - last_report_time
                
                should_report = (
                    completed % 100 == 0 or 
                    completed == total or
                    elapsed_since_last_report >= 3
                )
                
                if should_report and completed > last_report_completed:
                    requests_since_last_report = completed - last_report_completed
                    
                    if elapsed_since_last_report > 0 and requests_since_last_report > 0:
                        current_rate = requests_since_last_report / elapsed_since_last_report
                    else:
                        current_rate = 0
                    
                    status_line = f"[*] 进度: {completed}/{total} ({completed*100/total:.1f}%)"
                    if current_rate > 0:
                        status_line += f" - 速度: {current_rate:.1f} 请求/秒"
                    status_line += f" - 已发现: {len(found_dict)}"
                    print(status_line)
                    
                    last_report_time = current_time
                    last_report_completed = completed
        
        self.found_resources = found_dict
        
        if self._first_request_time:
            total_elapsed = time.time() - self._first_request_time
            avg_rate = self._request_count / total_elapsed if total_elapsed > 0 else 0
            
            print(f"\n{'='*60}")
            print("扫描统计:")
            print(f"{'='*60}")
            print(f"总请求数: {self._request_count}")
            print(f"总耗时(从第一个请求开始): {total_elapsed:.2f} 秒")
            print(f"平均速度: {avg_rate:.1f} 请求/秒")
            print(f"发现的疑似敏感资源: {len(found_dict)}")
            print(f"误报数量(已过滤): {len(self.false_positives)}")
        
        if self.sensitive_paths:
            found_paths = list(found_dict.keys())
            comparison = self._compare_with_sensitive_paths(found_paths)
            
            if comparison:
                print(f"\n{'='*60}")
                print("敏感路径对比结果:")
                print(f"{'='*60}")
                print(f"总敏感路径: {comparison['total_sensitive']}")
                print(f"已发现: {comparison['found_count']}")
                print(f"遗漏: {comparison['missing_count']}")
                print(f"发现率: {comparison['percentage']:.2f}%")
                
                if comparison['missing_paths']:
                    print(f"\n[!] 遗漏的敏感路径:")
                    for missing in comparison['missing_paths']:
                        print(f"    - {missing}")
                
                if comparison['found_paths']:
                    print(f"\n[+] 发现的敏感路径:")
                    for found in comparison['found_paths']:
                        print(f"    - {found}")
        
        if self.debug:
            print(f"\n{'='*60}")
            print("请求确认:")
            print(f"{'='*60}")
            print(f"计划发送请求数: {total}")
            print(f"实际发送请求数: {self._request_count}")
            print(f"实际请求路径数: {len(self._all_requested_paths)}")
            
            if total == self._request_count:
                print("[+] 确认: 所有路径都已发送请求!")
            else:
                print(f"[!] 警告: 有 {total - self._request_count} 个请求未发送!")
        
        return list(found_dict.values())
    
    def export_results(self, output_file=None):
        if not self.found_resources and not self.false_positives:
            print("[*] 没有发现敏感资源，也没有误报")
            return
        
        result_list = list(self.found_resources.values())
        
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write("发现的敏感资源:\n")
                f.write("=" * 80 + "\n\n")
                f.write(f"共发现: {len(result_list)} 个唯一资源\n\n")
                
                for resource in result_list:
                    f.write(f"URL: {resource['url']}\n")
                    f.write(f"原始路径: {resource['original_path']}\n")
                    f.write(f"状态码: {resource['status_code']}\n")
                    f.write(f"内容长度: {resource['content_length']}\n")
                    f.write(f"内容MD5: {resource['content_md5']}\n")
                    f.write(f"内容类型: {resource['content_type']}\n")
                    
                    if resource['redirect_chain']:
                        f.write(f"重定向链: {len(resource['redirect_chain'])} 次\n")
                        for i, redirect in enumerate(resource['redirect_chain']):
                            f.write(f"  {i+1}. {redirect['url']} (状态码: {redirect['status_code']})\n")
                    
                    f.write("-" * 40 + "\n\n")
                
                if self.false_positives:
                    f.write("\n\n误报列表(已过滤):\n")
                    f.write("=" * 80 + "\n\n")
                    f.write(f"共过滤: {len(self.false_positives)} 个误报\n\n")
                    
                    for fp in self.false_positives:
                        f.write(f"路径: {fp['path']}\n")
                        f.write(f"状态码: {fp['status_code']}\n")
                        f.write(f"内容长度: {fp['content_length']}\n")
                        f.write("-" * 40 + "\n\n")
            
            print(f"[*] 结果已保存到: {output_file}")
        
        return result_list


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
    parser.add_argument('--no-follow-redirects', action='store_true', help='不跟随重定向')
    parser.add_argument('--sensitive-paths', help='敏感路径文件路径，用于对比检测漏报')
    parser.add_argument('--debug', action='store_true', help='开启调试模式，显示详细信息')
    
    args = parser.parse_args()
    
    scanner = SensitiveResourceScanner(
        target_url=args.url,
        wordlist_path=args.wordlist,
        suffixes=args.suffixes,
        threads=args.threads,
        timeout=args.timeout,
        verify_ssl=not args.no_ssl_verify,
        follow_redirects=not args.no_follow_redirects,
        sensitive_paths_file=args.sensitive_paths,
        debug=args.debug
    )
    
    found = scanner.scan()
    
    if scanner.false_positives:
        print(f"\n{'='*60}")
        print("误报详情:")
        print(f"{'='*60}")
        print(f"误报数量: {len(scanner.false_positives)}")
        print(f"\n误报列表:")
        for fp in scanner.false_positives:
            print(f"    - {fp['path']} (状态码: {fp['status_code']}, 长度: {fp['content_length']})")
    
    if args.output:
        scanner.export_results(args.output)
    else:
        if found:
            print("\n" + "=" * 80)
            print("扫描结果汇总:")
            print("=" * 80)
            
            for resource in found:
                print(f"\n[+] {resource['original_path']}")
                print(f"    URL: {resource['url']}")
                print(f"    状态码: {resource['status_code']}")
                print(f"    内容长度: {resource['content_length']}")
                print(f"    内容类型: {resource['content_type']}")
                if resource['redirect_chain']:
                    print(f"    重定向: {len(resource['redirect_chain'])} 次")
        else:
            print("\n[*] 未发现敏感资源")
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
