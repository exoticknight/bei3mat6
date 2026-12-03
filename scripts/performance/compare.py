#!/usr/bin/env python3
"""F14.2 · macOS 同规模多图库对照。结果仅包含合成计数与测量条件。"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

from generate import FIXED, PASSWORD, ROOT

PIN = "c4abb24f8f075145ea6285e2fe7a1d9d14dddf870157c4465ef050ab53daf721"


def hashfile(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def keeper(cli, *args):
    return subprocess.check_output([cli, *args], input=(PASSWORD+"\n").encode(), stderr=subprocess.DEVNULL)


def measure_cli(cli, counter, db, operation):
    def sample(pid):
        return json.loads(subprocess.check_output([counter, str(pid)]))

    if operation == "open":
        with tempfile.TemporaryFile() as output:
            start = time.perf_counter_ns()
            with subprocess.Popen([cli, "ls", "-q", db], stdin=subprocess.PIPE, stdout=output, stderr=subprocess.DEVNULL) as process:
                process.stdin.write((PASSWORD+"\n").encode())
                process.stdin.close()
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
                elapsed = time.perf_counter_ns() - start
                metrics = sample(process.pid)
                if process.wait():
                    raise RuntimeError("KeePassXC 列表读取失败")
            output.seek(0)
            if set(output.read().decode().splitlines()) != {f"record-{i:03}" for i in range(128)}:
                raise ValueError("KeePassXC 输出未包含全部合成条目")
        metrics["open_to_list_ns"] = elapsed
        return metrics

    # The database stays open at both checkpoints. Export zero data to logs.
    prompt = b"Synthetic photos> "
    with subprocess.Popen([cli, "open", db], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        try:
            def command(value):
                process.stdin.write((value+"\n").encode())
                process.stdin.flush()
                buffer = bytearray()
                deadline = time.monotonic() + 20
                while not buffer.endswith(prompt):
                    if not select.select([process.stdout], [], [], max(0, deadline-time.monotonic()))[0]:
                        raise TimeoutError("等待 KeePassXC 已解锁交互提示符超时")
                    data = os.read(process.stdout.fileno(), 8192)
                    if not data or len(buffer)>65536:
                        raise ValueError("KeePassXC 交互输出异常")
                    buffer.extend(data)
            command(PASSWORD)
            before = sample(process.pid)
            command('edit --notes "F14 single edit" record-000')
            metrics = sample(process.pid)
            for key in ("logical_write_bytes", "disk_write_bytes"):
                metrics["single_edit_"+key] = metrics[key] - before[key]
            process.stdin.write(b"quit\n")
            process.stdin.flush()
            if process.wait(timeout=10):
                raise RuntimeError("KeePassXC 交互编辑退出失败")
        finally:
            if process.poll() is None:
                process.kill()
    if keeper(cli, "show", "-q", "-a", "Notes", db, "record-000").strip() != b"F14 single edit":
        raise ValueError("KeePassXC 未持久保存单条修改")
    return metrics


def drive(exe, scratch, counter, mode):
    env = dict(os.environ, B3_F14_SCRATCH=str(scratch), B3_F14_MODE=mode,
               B3_F14_SOURCE=str(FIXED), B3_F14_COUNTER=str(counter))
    subprocess.run([exe, "-test.run=^TestMacSameScalePerformanceDriver$", "-test.timeout=2m"], env=env, check=True)
    if mode in {"open", "edit"}:
        result = json.loads((scratch/"metrics.json").read_text())
        if mode == "edit":
            result.pop("open_to_list_ns")
        return result


def compare(cli, bundle, repetitions):
    cli = cli.resolve(strict=True)
    exe = (bundle/"Contents/MacOS/bei3mat6-runtime").resolve(strict=True)
    if platform.system() != "Darwin":
        raise RuntimeError("需要 macOS 的 libproc 内核计数")
    if hashfile(FIXED) != PIN:
        raise ValueError("固定性能样本摘要改变")
    version = subprocess.check_output([cli, "--version"], text=True).strip()
    if version != "KeePassXC 2.8.0":
        raise ValueError(f"需要 KeePassXC 2.8.0，当前为 {version}")
    rows = []
    with tempfile.TemporaryDirectory(prefix="bei3mat6-f14-") as temp:
        scratch = Path(temp)
        counter = scratch/"counters"
        subprocess.run(["cc", "-Wall", "-Werror", ROOT/"scripts/performance/rusage.c", "-o", counter], check=True)
        drive(exe, scratch, counter, "prepare")
        current = scratch/"current.b3vault"
        base = scratch/"base.b3vault"
        current.rename(base)
        db = scratch/"current.kdbx"
        for run in range(repetitions):
            order = ["MyGo", "KeePassXC"] if run % 2 == 0 else ["KeePassXC", "MyGo"]
            for product in order:
                for operation in ["open", "edit"]:
                    path, src = (current, base) if product == "MyGo" else (db, FIXED)
                    shutil.copyfile(src, path)
                    before = path.stat().st_size
                    if product == "MyGo":
                        metrics = drive(exe, scratch, counter, operation)
                        if operation == "edit":
                            drive(exe, scratch, counter, "verify")
                    else:
                        metrics = measure_cli(cli, counter, db, operation)
                    if metrics["peak_physical_footprint_bytes"] <= 0 or operation == "edit" and metrics["single_edit_logical_write_bytes"] <= 0:
                        raise RuntimeError("缺少 macOS 内核内存或写入计数")
                    rows.append(dict(product=product, operation=operation, repetition=run+1,
                                     file_before=before, file_after=path.stat().st_size, **metrics))
    medians = {}
    for product in ("MyGo", "KeePassXC"):
        opened = [r for r in rows if r["product"] == product and r["operation"] == "open"]
        edited = [r for r in rows if r["product"] == product and r["operation"] == "edit"]
        medians[product] = {
            "open_to_list_ms": statistics.median(row["open_to_list_ns"] for row in opened)/1e6,
            "open_peak_physical_footprint_bytes": statistics.median(row["peak_physical_footprint_bytes"] for row in opened),
            "edit_process_logical_write_bytes": statistics.median(row["logical_write_bytes"] for row in edited),
            "edit_process_disk_write_bytes": statistics.median(row["disk_write_bytes"] for row in edited),
            "single_edit_logical_write_bytes": statistics.median(row["single_edit_logical_write_bytes"] for row in edited),
            "single_edit_disk_write_bytes": statistics.median(row["single_edit_disk_write_bytes"] for row in edited),
        }
    return {"scenario":"F14.2", "verified":True, "fixture_sha256":PIN, "entries":128, "png_attachments":16,
            "fixture":"128 条合成登录资料，16 个独立 96×96 灰度 PNG，备测源由官方 CLI 生成；使用同一 KDBX 导入 MyGo，逐附件读回。",
            "macos":platform.mac_ver()[0], "architecture":platform.machine(), "keepassxc":version,
            "keepassxc_cli_sha256":hashfile(cli), "mygo_signed_worker_sha256":hashfile(exe.with_name("bei3mat6-key-worker")),
            "mygo_test_runtime_sha256":hashfile(exe),
            "mygo_git_head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),
            "scope":"每轮复制固定库并启动新进程，文件缓存未清空。MyGo 记录签名持钥进程启动至认证摘要列表返回，KeePassXC 记录 CLI 启动至 ls 返回；两方使用自己的 KDF 默认/测试配置。内核 RUSAGE_INFO_V4 读取进程生命周期实际物理内存峰值、逻辑写入和归属磁盘的字节。single_edit 由同一进程解锁后、编辑保存前后的内核计数相减；edit_process 包含开库。open 为无修改对照。计数限定到持钥进程或 CLI；系统元数据、整机物理介质写放大、GUI 和驱动进程不在口径内。",
            "mygo_kdf":"Argon2id，profile 1、64 MiB、3 次、并行度 4", "kdbx_format":"KDBX 3.1 / AES-KDF（官方 CLI 默认）", "medians":medians, "runs":rows}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cli", type=Path, required=True)
    p.add_argument("--business-bundle", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--repetitions", type=int, choices=range(1,21), default=3)
    a = p.parse_args()
    result = compare(a.cli, a.business_bundle, a.repetitions)
    a.output.write_text(json.dumps(result, ensure_ascii=False, indent=2)+"\n")
    print(json.dumps(result["medians"], ensure_ascii=False))


if __name__ == "__main__":
    main()
