import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox
import pandas as pd
import random
from datetime import datetime, timedelta
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import re
from urllib.parse import urlparse

# 全局界面配置
ctk.set_appearance_mode("light")
ctk.set_default_color_theme("blue")

# ========== Matplotlib中文修复 ==========
plt.rcParams["font.sans-serif"] = ["Microsoft YaHei"]
plt.rcParams["axes.unicode_minus"] = False

# ====================== 1. 生成模拟攻击/访问混合Nginx日志 ======================
def generate_nginx_log(log_count=3000):
    ips = ["192.168.1.101", "192.168.1.102", "10.0.0.55", "172.16.0.88", "203.0.113.22", "45.33.32.156"]
    methods = ["GET", "POST", "PUT", "DELETE"]
    paths = [
        "/api/user", "/api/order", "/login", "/static/img", "/index.html", "/api/goods",
        "/admin", "/phpmyadmin", "/shell.php", "/.env", "/wp-admin", "/backup.zip",
        "/etc/passwd", "/api/v1/account", "/api/upload"
    ]
    status_codes = [200,200,200,200,301,302,403,404,404,500,502]
    agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0) AppleWebKit/605.1.15",
        "curl/7.68.0", "python-requests/2.28", "Nessus-Scanner"
    ]
    referers = [
        "https://test.com", "https://admin.test.com", "-", "https://hackscan.com"
    ]
    log_lines = []
    now = datetime.now()

    for _ in range(log_count):
        ip = random.choice(ips)
        delta = timedelta(seconds=random.randint(0, 86400))
        log_time = now - delta
        time_str = log_time.strftime("%d/%b/%Y:%H:%M:%S +0800")
        method = random.choice(methods)
        path = random.choice(paths)
        status = random.choice(status_codes)
        size = random.randint(100, 50000)
        agent = random.choice(agents)
        ref = random.choice(referers)
        line = f'{ip} - - [{time_str}] "{method} {path} HTTP/1.1" {status} {size} "{ref}" "{agent}"'
        log_lines.append(line)
    return "\n".join(log_lines)

# ====================== 2. 日志解析 + 衍生计算字段 ======================
def parse_nginx_log(raw_log):
    lines = raw_log.strip().splitlines()
    data = []
    for line in lines:
        try:
            time_part = line.split("[")[1].split("]")[0]
            req_part = line.split('"')[1]
            ip = line.split(" ")[0]
            method, path, proto = req_part.split(" ")
            status = line.split('"')[2].strip().split(" ")[0]
            resp_size = line.split('"')[2].strip().split(" ")[1]
            referer = line.split('"')[3]
            ua = line.split('"')[5]

            code = int(status)
            if 200 <= code < 300:
                code_group = "2xx成功"
                is_200 = True
            elif 300 <= code < 400:
                code_group = "3xx重定向"
                is_200 = False
            elif 400 <= code < 500:
                code_group = "4xx客户端错误"
                is_200 = False
            else:
                code_group = "5xx服务端错误"
                is_200 = False

            domain = "-"
            if referer != "-":
                try:
                    domain = urlparse(referer).netloc
                except:
                    pass

            data.append({
                "client_ip": ip,
                "log_time_str": time_part,
                "method": method,
                "url_path": path,
                "status_code": code,
                "code_group": code_group,
                "is_200": is_200,
                "resp_size": int(resp_size),
                "referer_domain": domain,
                "user_agent": ua
            })
        except Exception:
            continue
    df = pd.DataFrame(data)
    return df

# ====================== 主界面程序 ======================
class AttackLogAnalyzer(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Nginx攻击日志深度分析工具 - 标签分页版")
        self.geometry("1420x780")
        self.df_cache = None    # 原始全量数据
        self.df_search = None    # 当前筛选展示数据
        self.canvas = None
        self.init_ui()

    def init_ui(self):
        # ========== 顶部操作栏第一行：生成/加载/导出/搜索 ==========
        top_frame1 = ctk.CTkFrame(self)
        top_frame1.pack(fill="x", padx=10, pady=(8,4))

        self.btn_gen = ctk.CTkButton(top_frame1, text="生成3000条攻击测试日志", command=self.gen_log)
        self.btn_gen.pack(side="left", padx=6)
        self.btn_load = ctk.CTkButton(top_frame1, text="读取本地.log日志文件", command=self.load_log_file)
        self.btn_load.pack(side="left", padx=6)
        self.btn_export = ctk.CTkButton(top_frame1, text="导出Excel", fg_color="#28a745", command=self.export_xlsx)
        self.btn_export.pack(side="left", padx=6)

        self.search_entry = ctk.CTkEntry(top_frame1, placeholder_text="搜索URL关键词(admin/shell等)", width=280)
        self.search_entry.pack(side="left", padx=15)
        self.btn_search = ctk.CTkButton(top_frame1, text="搜索", width=70, command=self.search_url)
        self.btn_search.pack(side="left")
        self.btn_reset_all = ctk.CTkButton(top_frame1, text="重置全部筛选", fg_color="#555555", command=self.reset_all_filter)
        self.btn_reset_all.pack(side="left", padx=6)

        # ========== 顶部操作栏第二行：200筛选 + 排序按钮 ==========
        top_frame2 = ctk.CTkFrame(self)
        top_frame2.pack(fill="x", padx=10, pady=(4,8))

        ctk.CTkLabel(top_frame2, text="状态筛选：").pack(side="left", padx=(0,6))
        self.btn_only_200 = ctk.CTkButton(top_frame2, text="仅200记录", width=110, command=self.filter_only_200)
        self.btn_only_200.pack(side="left", padx=4)
        self.btn_only_err = ctk.CTkButton(top_frame2, text="仅非200记录", width=110, fg_color="#d35400", command=self.filter_only_err)
        self.btn_only_err.pack(side="left", padx=4)

        ctk.CTkLabel(top_frame2, text="    排序：").pack(side="left", padx=(12,6))
        self.btn_time_asc = ctk.CTkButton(top_frame2, text="时间正序", width=90, command=self.sort_time_asc)
        self.btn_time_asc.pack(side="left", padx=4)
        self.btn_time_desc = ctk.CTkButton(top_frame2, text="时间倒序", width=90, command=self.sort_time_desc)
        self.btn_time_desc.pack(side="left", padx=4)
        self.btn_url_sort = ctk.CTkButton(top_frame2, text="URL字母排序", width=100, command=self.sort_url)
        self.btn_url_sort.pack(side="left", padx=4)

        # ========== 全局滚动容器 ==========
        self.scroll_main = ctk.CTkScrollableFrame(self)
        self.scroll_main.pack(fill="both", expand=True, padx=5)

        # ========== 标签页容器（核心改动：拆分聚合、明细） ==========
        self.tab_view = ctk.CTkTabview(self.scroll_main)
        self.tab_view.pack(fill="both", expand=True, padx=5, pady=5)
        # 创建两个标签
        self.tab_stat = self.tab_view.add("聚合统计 & 图表")
        self.tab_detail = self.tab_view.add("日志明细表格")

        # ========== 标签1：聚合统计图表区域 ==========
        stat_wrap = ctk.CTkFrame(self.tab_stat)
        stat_wrap.pack(fill="x", padx=5, pady=5)

        # 1.状态码分组
        self.frame_code = ctk.CTkFrame(stat_wrap, width=310, height=290)
        self.frame_code.pack(side="left", padx=6, pady=5)
        ctk.CTkLabel(self.frame_code, text="【状态码分组统计】", font=("",13,"bold")).pack()
        self.text_code = ctk.CTkTextbox(self.frame_code, width=290, height=240)
        self.text_code.pack(pady=5)
        self.text_code.insert("end", "等待加载日志")
        self.text_code.configure(state="disabled")

        # 2.域名TOP
        self.frame_domain = ctk.CTkFrame(stat_wrap, width=310, height=290)
        self.frame_domain.pack(side="left", padx=6, pady=5)
        ctk.CTkLabel(self.frame_domain, text="【来源域名访问TOP】", font=("",13,"bold")).pack()
        self.text_domain = ctk.CTkTextbox(self.frame_domain, width=290, height=240)
        self.text_domain.pack(pady=5)
        self.text_domain.insert("end", "等待加载日志")
        self.text_domain.configure(state="disabled")

        # 3.200URL
        self.frame_url_200 = ctk.CTkFrame(stat_wrap, width=330, height=290)
        self.frame_url_200.pack(side="left", padx=6, pady=5)
        ctk.CTkLabel(self.frame_url_200, text="【200成功URL 访问量降序】", font=("",13,"bold")).pack()
        self.text_url_200 = ctk.CTkTextbox(self.frame_url_200, width=310, height=240)
        self.text_url_200.pack(pady=5)
        self.text_url_200.insert("end", "等待加载日志")
        self.text_url_200.configure(state="disabled")

        # 4.非200URL
        self.frame_url_err = ctk.CTkFrame(stat_wrap, width=330, height=290)
        self.frame_url_err.pack(side="left", padx=6, pady=5)
        ctk.CTkLabel(self.frame_url_err, text="【非200异常URL 访问量降序】", font=("",13,"bold")).pack()
        self.text_url_err = ctk.CTkTextbox(self.frame_url_err, width=310, height=240)
        self.text_url_err.pack(pady=5)
        self.text_url_err.insert("end", "等待加载日志")
        self.text_url_err.configure(state="disabled")

        # 图表区域（放在统计标签页下方）
        chart_frame = ctk.CTkFrame(self.tab_stat, height=220)
        chart_frame.pack(fill="x", padx=5, pady=10)
        self.chart_container = ctk.CTkFrame(chart_frame)
        self.chart_container.pack(fill="both", expand=True, padx=5, pady=5)

        # ========== 标签2：日志明细表格区域 ==========
        table_label = ctk.CTkLabel(self.tab_detail, text="日志明细列表（搜索/筛选后仅展示匹配记录）", font=("",14,"bold"))
        table_label.pack(anchor="w", padx=12, pady=(10,0))
        table_wrap = ctk.CTkFrame(self.tab_detail, height=480)
        table_wrap.pack(fill="both", expand=True, padx=5, pady=5)

        self.tree = tk.ttk.Treeview(table_wrap, columns=(
            "ip", "time", "method", "url", "code", "code_group", "domain"
        ), show="headings")
        self.tree.heading("ip", text="客户端IP")
        self.tree.heading("time", text="请求时间")
        self.tree.heading("method", text="请求方式")
        self.tree.heading("url", text="请求URL")
        self.tree.heading("code", text="状态码")
        self.tree.heading("code_group", text="状态分组")
        self.tree.heading("domain", text="来源域名")

        self.tree.column("ip", width=140)
        self.tree.column("time", width=200)
        self.tree.column("method", width=70)
        self.tree.column("url", width=260)
        self.tree.column("code", width=70)
        self.tree.column("code_group", width=110)
        self.tree.column("domain", width=180)
        self.tree.pack(fill="both", expand=True)

    # 生成测试日志
    def gen_log(self):
        log_text = generate_nginx_log(3000)
        self.df_cache = parse_nginx_log(log_text)
        self.reset_all_filter()
        messagebox.showinfo("完成", "已生成3000条混合攻击扫描日志并解析")

    # 读取本地日志
    def load_log_file(self):
        path = filedialog.askopenfilename(filetypes=[("日志文件", "*.log"), ("全部文件", "*.*")])
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            self.df_cache = parse_nginx_log(content)
            self.reset_all_filter()
        except Exception as e:
            messagebox.showerror("读取失败", f"{str(e)}")

    # 关键词搜索URL
    def search_url(self):
        if self.df_cache is None:
            messagebox.showwarning("提示", "请先加载日志")
            return
        keyword = self.search_entry.get().strip().lower()
        if not keyword:
            self.reset_all_filter()
            return
        mask = self.df_cache["url_path"].str.lower().str.contains(keyword)
        self.df_search = self.df_cache[mask].copy()
        self.refresh_all()
        messagebox.showinfo("搜索完成", f"匹配到 {len(self.df_search)} 条含「{keyword}」的URL记录")

    # 筛选：仅200
    def filter_only_200(self):
        if self.df_cache is None:
            return
        self.df_search = self.df_cache[self.df_cache["is_200"] == True].copy()
        self.refresh_all()

    # 筛选：仅非200
    def filter_only_err(self):
        if self.df_cache is None:
            return
        self.df_search = self.df_cache[self.df_cache["is_200"] == False].copy()
        self.refresh_all()

    # 排序：时间正序（旧→新）
    def sort_time_asc(self):
        if self.df_search is None:
            return
        self.df_search = self.df_search.sort_values("log_time_str", ascending=True)
        self.refresh_table_only()

    # 排序：时间倒序（新→旧）
    def sort_time_desc(self):
        if self.df_search is None:
            return
        self.df_search = self.df_search.sort_values("log_time_str", ascending=False)
        self.refresh_table_only()

    # 排序：URL字母升序
    def sort_url(self):
        if self.df_search is None:
            return
        self.df_search = self.df_search.sort_values("url_path", ascending=True)
        self.refresh_table_only()

    # 重置所有筛选、搜索、排序
    def reset_all_filter(self):
        if self.df_cache is not None:
            self.df_search = self.df_cache.copy()
            self.search_entry.delete(0, "end")
            self.refresh_all()

    # 导出Excel
    def export_xlsx(self):
        if self.df_search is None or len(self.df_search) == 0:
            messagebox.showwarning("提示", "无数据可导出")
            return
        save_path = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel表格", "*.xlsx")],
            initialfile="攻击日志分析结果.xlsx"
        )
        if save_path:
            out_df = self.df_search.copy()
            out_df = out_df.rename(columns={"log_time_str":"log_time"})
            out_df.to_excel(save_path, index=False, engine="openpyxl")
            messagebox.showinfo("导出成功", f"已保存至：{save_path}")

    # 只刷新表格（排序专用，不重绘统计图表）
    def refresh_table_only(self):
        df = self.df_search
        self.tree.delete(*self.tree.get_children())
        sample = df.head(300)
        for _, row in sample.iterrows():
            self.tree.insert("", "end", values=(
                row["client_ip"],
                row["log_time_str"],
                row["method"],
                row["url_path"],
                row["status_code"],
                row["code_group"],
                row["referer_domain"]
            ))

    # 刷新全部统计、图表、表格
    def refresh_all(self):
        df = self.df_search
        if df is None or len(df) == 0:
            self.tree.delete(*self.tree.get_children())
            return

        # 1.状态码分组
        group_code = df["code_group"].value_counts().sort_values(ascending=False)
        self.text_code.configure(state="normal")
        self.text_code.delete("1.0", "end")
        self.text_code.insert("end", f"{'分组':<10} | 访问次数\n------------------------\n")
        for k, v in group_code.items():
            self.text_code.insert("end", f"{k:<10} | {v}\n")
        self.text_code.configure(state="disabled")

        # 2.域名TOP15 对齐修复
        domain_cnt = df["referer_domain"].value_counts().head(15)
        self.text_domain.configure(state="normal")
        self.text_domain.delete("1.0", "end")
        self.text_domain.insert("end", f"{'域名':<22} | 访问量\n------------------------\n")
        for k, v in domain_cnt.items():
            self.text_domain.insert("end", f"{k:<22} | {v}\n")
        self.text_domain.configure(state="disabled")

        # 3.200URL TOP20
        df_200 = df[df["is_200"] == True]
        url_200 = df_200["url_path"].value_counts().head(20)
        self.text_url_200.configure(state="normal")
        self.text_url_200.delete("1.0", "end")
        self.text_url_200.insert("end", f"{'URL路径':<30} | 访问次数\n------------------------\n")
        for k, v in url_200.items():
            self.text_url_200.insert("end", f"{k:<30} | {v}\n")
        self.text_url_200.configure(state="disabled")

        # 4.非200URL TOP20
        df_err = df[df["is_200"] == False]
        url_err = df_err["url_path"].value_counts().head(20)
        self.text_url_err.configure(state="normal")
        self.text_url_err.delete("1.0", "end")
        self.text_url_err.insert("end", f"{'URL路径':<30} | 异常次数\n------------------------\n")
        for k, v in url_err.items():
            self.text_url_err.insert("end", f"{k:<30} | {v}\n")
        self.text_url_err.configure(state="disabled")

        # 图表
        plt.clf()
        fig, ax = plt.subplots(figsize=(13, 2.1), dpi=100)
        group_code.plot(kind="bar", ax=ax, color=["#27ae60", "#f39c12", "#e74c3c", "#9b59b6"])
        ax.set_title("HTTP状态码分组访问总量统计", fontsize=13)
        ax.set_xlabel("状态码分组", fontsize=11)
        ax.set_ylabel("请求总次数", fontsize=11)
        plt.tight_layout()
        if self.canvas:
            self.canvas.get_tk_widget().destroy()
        self.canvas = FigureCanvasTkAgg(fig, master=self.chart_container)
        self.canvas.draw()
        self.canvas.get_tk_widget().pack(fill="both", expand=True)

        # 表格
        self.refresh_table_only()

if __name__ == "__main__":
    app = AttackLogAnalyzer()
    app.mainloop()