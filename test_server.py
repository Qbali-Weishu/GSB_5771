#!/usr/bin/env python3
"""
测试HTTP服务器 - 用于提供测试站点
支持自定义404页面，用于测试误报过滤
"""

import http.server
import os
import sys
from pathlib import Path


class TestHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=Path(__file__).parent / 'test_site', **kwargs)
    
    def do_GET(self):
        path = self.path.split('?')[0]
        
        if path.endswith('/'):
            index_path = path + 'index.html'
            full_path = os.path.join(self.directory, index_path.lstrip('/'))
            if os.path.exists(full_path):
                self.path = index_path
            else:
                self.path = path
        
        super().do_GET()
    
    def send_error(self, code, message=None):
        if code == 404:
            error_page = '''
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>404 - 页面未找到</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            color: white;
            text-align: center;
        }
        .error-container {
            padding: 40px;
        }
        .error-code {
            font-size: 120px;
            font-weight: bold;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }
        .error-message {
            font-size: 24px;
            margin: 20px 0;
        }
        .back-link {
            color: #fff;
            text-decoration: none;
            padding: 10px 20px;
            background: rgba(255,255,255,0.2);
            border-radius: 5px;
            display: inline-block;
        }
        .back-link:hover {
            background: rgba(255,255,255,0.3);
        }
    </style>
</head>
<body>
    <div class="error-container">
        <div class="error-code">404</div>
        <div class="error-message">抱歉，您访问的页面不存在</div>
        <a href="/" class="back-link">返回首页</a>
    </div>
</body>
</html>
'''
            self.send_response(404)
            self.send_header('Content-type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(error_page.encode('utf-8'))
        else:
            super().send_error(code, message)
    
    def log_message(self, format, *args):
        print(f"[SERVER] {args[0]}")


def main():
    port = 8000
    if len(sys.argv) > 1:
        port = int(sys.argv[1])
    
    server_address = ('', port)
    httpd = http.server.HTTPServer(server_address, TestHTTPRequestHandler)
    
    print(f"[*] 测试服务器启动在 http://127.0.0.1:{port}/")
    print(f"[*] 服务目录: {Path(__file__).parent / 'test_site'}")
    print(f"[*] 按 Ctrl+C 停止服务器")
    print("-" * 60)
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] 服务器已停止")
        httpd.shutdown()


if __name__ == '__main__':
    main()
