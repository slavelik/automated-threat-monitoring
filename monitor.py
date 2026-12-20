import json
import sys
import os
from pathlib import Path

import matplotlib
import pandas as pd
import requests

matplotlib.use("Agg")
import matplotlib.pyplot as plt


ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
DNS_LIMIT = 10
CVSS_LIMIT = 7.0
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "").strip()
VULNERS_URL = "https://vulners.com/api/v4/search/references"
VULNERS_ID_URL = "https://vulners.com/api/v3/search/id"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def analyze_dns(path):
    """самый загруженный интервал в 60 секунд для каждого IP"""
    rows = []
    with path.open(encoding="utf-8-sig") as log:
        for line in log:
            if not line.strip():
                continue
            event = json.loads(line)
            if event.get("event_type") != "dns":
                continue
            if event["dns"].get("type") in ("query", "request"):
                rows.append((event["src_ip"], event["timestamp"]))

    df = pd.DataFrame(rows, columns=["ip", "time"])
    df["time"] = pd.to_datetime(df["time"], utc=True)
    stats = []
    for ip, group in df.sort_values("time").groupby("ip"):
        # Скользящее окно учитывает и всплески на границе двух минут.
        counts = pd.Series(1, index=group["time"]).rolling("60s").sum()
        peak = int(counts.max())
        stats.append({
            "ip": ip,
            "requests": len(group),
            "peak_60s": peak,
            "peak_end_utc": counts.idxmax().isoformat(),
            "suspicious": peak >= DNS_LIMIT,
        })
    return sorted(stats, key=lambda row: row["peak_60s"], reverse=True)


def parse_vulners(records):
    """оценки CVSS 3.1 из записей NetScaler"""
    scores = {}
    for entry in records:
        metric = (entry.get("cvss3") or {}).get("cvssV3") or {}
        if metric.get("version") == "3.1":
            scores[entry["id"]] = float(metric["baseScore"])
        elif (entry.get("cvss") or {}).get("version") == "3.1":
            scores[entry["id"]] = float(entry["cvss"]["score"])
    return scores


def parse_nvd(data):
    """оценки CVSS 3.1 из записей NVD"""
    scores = {}
    for item in data["vulnerabilities"]:
        cve = item["cve"]
        for metric in cve["metrics"]["cvssMetricV31"]:
            if metric["type"] == "Primary":
                scores[cve["id"]] = float(metric["cvssData"]["baseScore"])
                break
    return scores


def get_scores(source, url, params, parser, sample):
    """оценки CVSS 3.1 из API или из сохранённого файла"""
    with_key = source == "Vulners" and bool(VULNERS_API_KEY)

    try:
        # Авторизованный запрос к Vulners API
        if with_key:
            print("Vulners — выполняется запрос с API-ключом.")

            headers = {
                "X-Api-Key": VULNERS_API_KEY
            }

            payload = {
                "id": [
                    "CVE-2023-6548",
                    "CVE-2023-6549"
                ],
                "fields": ["id", "cvss", "cvss3"]
            }

            response = requests.post(
                VULNERS_ID_URL,
                headers=headers,
                json=payload,
                timeout=10,
                allow_redirects=False
            )

        # Обычный запрос к NVD или Vulners без ключа
        else:
            if source == "Vulners":
                print("Vulners — API-ключ не обнаружен.")

            response = requests.get(
                url,
                params=params,
                timeout=10
            )

        # Проверка ответа сервера
        print(f"{source} — HTTP {response.status_code}")

        response.raise_for_status()

        data = response.json()

        # Обработка ответа Vulners
        if with_key:
            if data.get("result") == "error":
                raise ValueError("Vulners отклонил запрос")

            documents = data["data"]["documents"]
            data = []

            for name, document in documents.items():
                if document:
                    cve = (document.get("id") or name).split(":")[-1]
                    data.append({**document, "id": cve})

        elif source == "Vulners":
            data = data.get("result", data)["references"]["cve"]

        # Извлечение оценок CVSS
        scores = parser(data)

        if not scores:
            raise ValueError("Нет оценок CVSS 3.1")

        print(f"{source} — получено из API, записей {len(scores)}.")

        return scores, "API"

    except requests.Timeout:
        print(f"{source} — превышено время ожидания.")

    except requests.HTTPError as error:
        status = error.response.status_code

        if error.response.headers.get("cf-mitigated") == "challenge":
            print(f"{source} — запрос остановлен Cloudflare.")
        elif status == 401:
            print(f"{source} — ошибка авторизации.")
        elif status == 403:
            print(f"{source} — доступ запрещён.")
        elif status == 429:
            print(f"{source} — превышен лимит запросов.")
        else:
            print(f"{source} — ошибка HTTP {status}.")

    except requests.RequestException:
        print(f"{source} — ошибка сетевого запроса.")

    except (ValueError, KeyError, TypeError, AttributeError):
        print(f"{source} — ошибка обработки ответа API.")

    # Использование локального файла при ошибке
    print(f"{source} — использую сохранённые данные из data/{sample}.")

    with (DATA / sample).open(encoding="utf-8") as file:
        return parser(json.load(file)), f"data/{sample}"


def analyze_cves():
    """оценки CVSS 3.1 из Vulners и NVD для двух CVE, которые были в отчёте CISA"""
    vulners, v_mode = get_scores(
        "Vulners", VULNERS_URL,
        {"id": "CISA:557F7C0025CE6689510F7BB5E16465B3", "type": "cve",
         "fields": '["id","cvss3","cvss"]'},
        parse_vulners, "vulners.json",
    )
    nvd, n_mode = get_scores(
        "NVD", NVD_URL, {"cveIds": "CVE-2023-38545,CVE-2023-38546"},
        parse_nvd, "nvd.json",
    )
    results = []
    for source, scores in [("Vulners", vulners), ("NVD", nvd)]:
        for cve, score in scores.items():
            results.append({
                "id": cve, "source": source, "cvss_3_1": score,
                "high_cvss": score >= CVSS_LIMIT,
            })
    return results, {"Vulners": v_mode, "NVD": n_mode}


def respond(addresses, vulnerabilities):
    """имитация действий по обнаруженным угрозам"""
    for row in addresses:
        if row["suspicious"]:
            row["action"] = "Имитация блокировки IP"
            print(f"[ИМИТАЦИЯ] Блокировка {row['ip']} — "
                  f"{row['peak_60s']} DNS-запросов за 60 с.")
    for row in vulnerabilities:
        if row["high_cvss"]:
            row["action"] = "Уведомление в консоли"
            print(f"[ВНИМАНИЕ] {row['id']} ({row['source']}), "
                  f"CVSS 3.1 = {row['cvss_3_1']:.1f}. Проверьте обновления ПО.")


def plot_dns(addresses):
    """горизонтальная диаграмма для 5 IP с наибольшей пиковой частотой"""
    top = addresses[:5]
    peaks = [row["peak_60s"] for row in top]
    colors = ["#C74423" if row["suspicious"] else "#28728A" for row in top]
    ink = "#142F44"
    fig, ax = plt.subplots(figsize=(9, 5), dpi=170)
    fig.subplots_adjust(left=0.20, right=0.94, top=0.71, bottom=0.16)
    fig.text(0.06, 0.88, "Пиковая частота DNS-запросов", color=ink,
             fontsize=21, weight="bold")
    fig.text(0.06, 0.80, "Максимальное число запросов с одного IP за 60 секунд",
             fontsize=12, color="#496278")
    bars = ax.barh([row["ip"] for row in top], peaks, height=0.55, color=colors)
    ax.invert_yaxis()
    ax.bar_label(bars, padding=7, fontsize=11, weight="bold", color=ink)
    ax.set_xlim(0, max([DNS_LIMIT] + peaks) * 1.15)
    ax.axvline(DNS_LIMIT, linestyle="--", linewidth=1.3, color=ink)
    ax.text(DNS_LIMIT, 1.02, f"Порог {DNS_LIMIT}", transform=ax.get_xaxis_transform(),
            ha="center", color=ink, fontsize=10)
    ax.set_axisbelow(True)
    ax.xaxis.set_major_locator(plt.MaxNLocator(nbins=5, steps=[1, 2, 5, 10], integer=True))
    ax.grid(axis="x", color="#E0E7ED")
    ax.spines[:].set_visible(False)
    ax.tick_params(length=0, pad=9, labelsize=11, colors=ink)
    fig.text(0.06, 0.04, f"Suricata EVE  ·  {len(top)} из {len(addresses)} IP-адресов",
             fontsize=10, color="#496278")
    fig.text(0.42, 0.04, "■  Требует проверки", color="#C74423", fontsize=10)
    fig.text(0.72, 0.04, "■  Ниже порога", color="#28728A", fontsize=10)
    fig.savefig(ROOT / "dns_top5.png")
    plt.close(fig)


def main():
    addresses = analyze_dns(DATA / "eve.json")
    total = sum(row["requests"] for row in addresses)
    print(f"Suricata — {total} DNS-запросов с {len(addresses)} IP-адресов.")
    cves, sources = analyze_cves()
    respond(addresses, cves)
    suspicious = sum(row["suspicious"] for row in addresses)
    high = sum(row["high_cvss"] for row in cves)
    report = {
        "sources": {"Suricata": "data/eve.json", **sources},
        "thresholds": {"dns_per_60s": DNS_LIMIT, "cvss_3_1": CVSS_LIMIT},
        "summary": {
            "dns_requests": total,
            "ips_checked": len(addresses), "suspicious_ips": suspicious,
            "cves_checked": len(cves), "high_cvss": high,
        },
        "dns": addresses,
        "vulnerabilities": cves,
    }
    with (ROOT / "report.json").open("w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)
        file.write("\n")
    plot_dns(addresses)
    print(f"Подозрительных IP — {suspicious} из {len(addresses)}. "
          f"Уязвимостей с CVSS от {CVSS_LIMIT} — {high} из {len(cves)}.")
    print("Сохранены report.json и dns_top5.png.")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
