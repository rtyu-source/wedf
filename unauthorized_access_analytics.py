"""
Аналітичний звіт щодо частоти спроб несанкціонованого доступу.
Курсова робота з дисципліни «Алгоритмізація та програмування».

Програма реалізує:
  - генерацію (або завантаження) журналу подій авторизації;
  - власні реалізації алгоритмів сортування, агрегації, виявлення аномалій;
  - інтерактивний веб-звіт на базі Streamlit;
  - експорт результатів у форматах CSV та PNG.
"""

from __future__ import annotations

import csv
import io
import math
import os
import random
from collections import deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from typing import Iterable

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import streamlit as st


# -----------------------------------------------------------------------------
# 1. Модель даних
# -----------------------------------------------------------------------------

@dataclass
class AccessEvent:
    """Подія спроби доступу до інформаційної системи."""

    timestamp: datetime
    source_ip: str
    username: str
    service: str
    attempt_type: str
    status: str
    country: str
    user_agent: str

    def as_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat(sep=" ", timespec="seconds")
        return d


# -----------------------------------------------------------------------------
# 2. Генерація синтетичного журналу
# -----------------------------------------------------------------------------

SERVICES = ["ssh", "rdp", "vpn", "web-admin", "ftp", "smb", "smtp", "ldap"]
ATTEMPT_TYPES = [
    "password_brute_force",
    "credential_stuffing",
    "dictionary_attack",
    "valid_login",
    "expired_password",
    "mfa_failure",
    "ip_blacklisted",
]
COUNTRIES = ["UA", "US", "DE", "PL", "RU", "CN", "IN", "BR", "TR", "VN", "FR", "GB"]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "Mozilla/5.0 (X11; Linux x86_64)",
    "curl/8.4.0",
    "python-requests/2.31",
    "Hydra/9.5",
    "OpenSSH_8.9",
    "PuTTY/0.78",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_4)",
]
USERNAMES = [
    "admin", "root", "guest", "user", "operator", "support",
    "test", "ftpuser", "oracle", "postgres", "backup",
    "administrator", "sysadmin", "service", "monitor",
    "podvalnyi", "sergeev", "petrenko", "ivanenko", "kovalenko",
]


def random_ip(rng: random.Random) -> str:
    """Псевдовипадкова IPv4-адреса (без зарезервованих діапазонів 0.* та 127.*)."""
    while True:
        a = rng.randint(1, 254)
        if a not in (10, 127, 169, 192):
            return f"{a}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def generate_events(
    n: int = 5000,
    seed: int = 42,
    days: int = 30,
    start: datetime | None = None,
) -> list[AccessEvent]:
    """Генерує синтетичний журнал подій авторизації.

    Модель базується на трьох групах активності:
      * фоновий рівномірний шум легітимних входів;
      * групи bruteforce-сплесків від невеликого пулу IP-адрес;
      * добова сезонність (більше подій робочими годинами).
    """

    rng = random.Random(seed)
    if start is None:
        start = datetime(2026, 3, 1, 0, 0, 0)

    attacker_pool = [random_ip(rng) for _ in range(15)]
    legit_pool = [random_ip(rng) for _ in range(80)]

    events: list[AccessEvent] = []
    total_seconds = days * 24 * 3600

    # --- фоновий потік легітимних/змішаних спроб ---
    for _ in range(int(n * 0.55)):
        offset = rng.randint(0, total_seconds)
        ts = start + timedelta(seconds=offset)
        # добова сезонність: години 8..19 більш імовірні
        hour_weight = 1.0 + 0.6 * math.cos((ts.hour - 13) * math.pi / 12)
        if rng.random() > hour_weight / 1.6:
            offset = rng.randint(0, total_seconds)
            ts = start + timedelta(seconds=offset)

        ip = rng.choice(legit_pool)
        attempt_type = rng.choices(
            ATTEMPT_TYPES,
            weights=[1, 1, 1, 12, 2, 2, 1],
            k=1,
        )[0]
        status = "success" if attempt_type == "valid_login" and rng.random() < 0.92 else "fail"
        events.append(
            AccessEvent(
                timestamp=ts,
                source_ip=ip,
                username=rng.choice(USERNAMES),
                service=rng.choice(SERVICES),
                attempt_type=attempt_type,
                status=status,
                country=rng.choices(COUNTRIES, weights=[40, 8, 6, 5, 3, 3, 3, 2, 2, 2, 3, 3], k=1)[0],
                user_agent=rng.choice(USER_AGENTS),
            )
        )

    # --- bruteforce-сплески ---
    burst_count = max(5, int(n * 0.02))
    for _ in range(burst_count):
        attacker_ip = rng.choice(attacker_pool)
        burst_start = start + timedelta(seconds=rng.randint(0, total_seconds - 3600))
        burst_len = rng.randint(40, 250)
        for k in range(burst_len):
            ts = burst_start + timedelta(seconds=k * rng.randint(1, 6))
            attempt_type = rng.choices(
                ["password_brute_force", "dictionary_attack", "credential_stuffing"],
                weights=[5, 3, 2],
                k=1,
            )[0]
            events.append(
                AccessEvent(
                    timestamp=ts,
                    source_ip=attacker_ip,
                    username=rng.choice(USERNAMES),
                    service=rng.choice(["ssh", "rdp", "vpn", "ftp"]),
                    attempt_type=attempt_type,
                    status="fail" if rng.random() < 0.97 else "success",
                    country=rng.choice(["RU", "CN", "VN", "IN", "TR", "BR"]),
                    user_agent=rng.choice(["Hydra/9.5", "python-requests/2.31", "curl/8.4.0"]),
                )
            )

    # --- кілька «вузьких» атак на конкретний обліковий запис ---
    for _ in range(3):
        target = rng.choice(["admin", "root", "administrator"])
        for _ in range(rng.randint(80, 200)):
            offset = rng.randint(0, total_seconds)
            ts = start + timedelta(seconds=offset)
            events.append(
                AccessEvent(
                    timestamp=ts,
                    source_ip=random_ip(rng),
                    username=target,
                    service=rng.choice(["ssh", "rdp", "web-admin"]),
                    attempt_type="credential_stuffing",
                    status="fail",
                    country=rng.choice(COUNTRIES),
                    user_agent="python-requests/2.31",
                )
            )

    events.sort(key=lambda e: e.timestamp)
    return events


# -----------------------------------------------------------------------------
# 3. Власні реалізації алгоритмів
# -----------------------------------------------------------------------------

def quicksort(items: list, key=lambda x: x) -> list:
    """Класичний QuickSort з вибором опорного елемента посередині.

    Складність у середньому O(n log n), у гіршому випадку O(n^2).
    Реалізація стійка до вже відсортованих масивів завдяки median-of-three pivot.
    """

    if len(items) <= 1:
        return list(items)
    a, b, c = items[0], items[len(items) // 2], items[-1]
    pivot_candidates = sorted([a, b, c], key=key)
    pivot = pivot_candidates[1]
    pivot_key = key(pivot)
    less, equal, greater = [], [], []
    for item in items:
        k = key(item)
        if k < pivot_key:
            less.append(item)
        elif k > pivot_key:
            greater.append(item)
        else:
            equal.append(item)
    return quicksort(less, key) + equal + quicksort(greater, key)


def hash_count(values: Iterable) -> dict:
    """Підрахунок частот через словник (хеш-таблицю). Складність O(n)."""
    counts: dict = {}
    for v in values:
        counts[v] = counts.get(v, 0) + 1
    return counts


def top_k(counts: dict, k: int = 10) -> list[tuple]:
    """Повертає top-K елементів за спаданням частоти.

    Сортування — власною реалізацією quicksort,
    щоб не залежати від вбудованого sorted у ключових місцях звіту.
    """
    items = list(counts.items())
    sorted_items = quicksort(items, key=lambda kv: -kv[1])
    return sorted_items[:k]


def sliding_window_rate(
    timestamps: list[datetime],
    window_seconds: int = 300,
) -> list[int]:
    """Кількість подій у ковзному вікні фіксованої тривалості.

    Алгоритм: deque з двома вказівниками. Складність O(n).
    Часові мітки повинні бути попередньо відсортовані за зростанням.
    """
    rates: list[int] = []
    window: deque[datetime] = deque()
    for ts in timestamps:
        window.append(ts)
        while window and (ts - window[0]).total_seconds() > window_seconds:
            window.popleft()
        rates.append(len(window))
    return rates


def zscore_anomalies(values: list[float], threshold: float = 3.0) -> list[int]:
    """Повертає індекси значень, що виходять за |z| > threshold.

    Класичний статистичний метод виявлення аномалій. O(n) на проході.
    """
    if not values:
        return []
    n = len(values)
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / n
    sd = math.sqrt(var) if var > 0 else 0.0
    if sd == 0:
        return []
    return [i for i, v in enumerate(values) if abs((v - mean) / sd) > threshold]


def shannon_entropy(counts: dict) -> float:
    """Ентропія Шеннона у бітах.

    Інтерпретація: чим вища ентропія розподілу IP-джерел, тим
    більше «розпорошених» IP — характерна ознака credential stuffing.
    """
    total = sum(counts.values())
    if total == 0:
        return 0.0
    h = 0.0
    for c in counts.values():
        if c == 0:
            continue
        p = c / total
        h -= p * math.log2(p)
    return h


def percentile(values: list[float], q: float) -> float:
    """Перцентиль q∈[0,100] через лінійну інтерполяцію.

    Реалізовано на квіксорті, щоб уникнути numpy-залежності у ядрі алгоритмів.
    """
    if not values:
        return 0.0
    s = quicksort(values)
    if len(s) == 1:
        return float(s[0])
    pos = (q / 100.0) * (len(s) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(s[lo])
    frac = pos - lo
    return float(s[lo] * (1 - frac) + s[hi] * frac)


# -----------------------------------------------------------------------------
# 4. Аналітичні зведення
# -----------------------------------------------------------------------------

@dataclass
class AnalyticsReport:
    total_events: int
    failed_events: int
    success_rate: float
    unique_ips: int
    unique_usernames: int
    top_ips: list[tuple]
    top_users: list[tuple]
    top_services: list[tuple]
    top_countries: list[tuple]
    hourly_distribution: dict
    weekday_distribution: dict
    entropy_ip: float
    burst_threshold: float
    anomaly_indices: list[int] = field(default_factory=list)


def build_report(df: pd.DataFrame, window_seconds: int = 300) -> AnalyticsReport:
    """Збирає основний звіт по DataFrame подій."""
    total = len(df)
    failed = int((df["status"] == "fail").sum())
    success_rate = 0.0 if total == 0 else (total - failed) / total

    ip_counts = hash_count(df["source_ip"].tolist())
    user_counts = hash_count(df["username"].tolist())
    svc_counts = hash_count(df["service"].tolist())
    country_counts = hash_count(df["country"].tolist())

    timestamps = df["timestamp"].tolist()
    rates = sliding_window_rate(timestamps, window_seconds=window_seconds)
    burst_threshold = percentile([float(r) for r in rates], 99.0) if rates else 0.0
    anomalies = zscore_anomalies([float(r) for r in rates], threshold=3.0)

    hourly = hash_count([ts.hour for ts in timestamps])
    weekday = hash_count([ts.strftime("%A") for ts in timestamps])

    return AnalyticsReport(
        total_events=total,
        failed_events=failed,
        success_rate=success_rate,
        unique_ips=len(ip_counts),
        unique_usernames=len(user_counts),
        top_ips=top_k(ip_counts, 15),
        top_users=top_k(user_counts, 15),
        top_services=top_k(svc_counts, 10),
        top_countries=top_k(country_counts, 10),
        hourly_distribution=hourly,
        weekday_distribution=weekday,
        entropy_ip=shannon_entropy(ip_counts),
        burst_threshold=burst_threshold,
        anomaly_indices=anomalies,
    )


# -----------------------------------------------------------------------------
# 5. Збереження результатів
# -----------------------------------------------------------------------------

def save_csv(events: list[AccessEvent], path: str) -> None:
    """Зберігає журнал подій у CSV."""
    if not events:
        return
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(events[0].as_dict().keys()))
        writer.writeheader()
        for ev in events:
            writer.writerow(ev.as_dict())


def save_summary_png(report: AnalyticsReport, path: str) -> None:
    """Зберігає узагальнений рисунок з ключовими графіками."""
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))

    # Top IPs
    ips, counts = zip(*report.top_ips[:10]) if report.top_ips else ([], [])
    axes[0, 0].barh(list(ips)[::-1], list(counts)[::-1], color="#c0392b")
    axes[0, 0].set_title("Топ-10 IP-адрес за кількістю спроб")
    axes[0, 0].set_xlabel("Спроб")

    # Hourly
    hours = list(range(24))
    hourly_counts = [report.hourly_distribution.get(h, 0) for h in hours]
    axes[0, 1].bar(hours, hourly_counts, color="#2980b9")
    axes[0, 1].set_title("Розподіл спроб за годинами доби")
    axes[0, 1].set_xlabel("Година")
    axes[0, 1].set_ylabel("Спроб")

    # Top users
    users, ucounts = zip(*report.top_users[:10]) if report.top_users else ([], [])
    axes[1, 0].barh(list(users)[::-1], list(ucounts)[::-1], color="#27ae60")
    axes[1, 0].set_title("Топ-10 атакованих облікових записів")
    axes[1, 0].set_xlabel("Спроб")

    # Countries
    countries, ccounts = zip(*report.top_countries[:10]) if report.top_countries else ([], [])
    axes[1, 1].bar(list(countries), list(ccounts), color="#f39c12")
    axes[1, 1].set_title("Топ-10 країн-джерел")
    axes[1, 1].set_ylabel("Спроб")

    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)


# -----------------------------------------------------------------------------
# 6. Streamlit-інтерфейс
# -----------------------------------------------------------------------------

def events_to_dataframe(events: list[AccessEvent]) -> pd.DataFrame:
    df = pd.DataFrame([e.as_dict() for e in events])
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


@st.cache_data(show_spinner="Генерація журналу подій…")
def cached_dataset(n: int, seed: int, days: int) -> pd.DataFrame:
    """Кешований DataFrame синтетичного журналу.
    Кешем керують примітивні параметри — DataFrame не хешується."""
    events = generate_events(n=n, seed=seed, days=days)
    return events_to_dataframe(events)


@st.cache_data(show_spinner="Обчислення аналітики…")
def cached_synth_analytics(n: int, seed: int, days: int, window_seconds: int):
    """Повертає (df, report, rates) для синтетичного датасету. Кеш — за ключем
    параметрів. Це уникає хешування DataFrame і робить переключення слайдерів
    миттєвим, поки параметри незмінні."""
    df = cached_dataset(n=n, seed=seed, days=days)
    report = build_report(df, window_seconds=window_seconds)
    rates = sliding_window_rate(df["timestamp"].tolist(), window_seconds=window_seconds)
    return df, report, rates


def analyze_uploaded(df: pd.DataFrame, window_seconds: int):
    report = build_report(df, window_seconds=window_seconds)
    rates = sliding_window_rate(df["timestamp"].tolist(), window_seconds=window_seconds)
    return df, report, rates


def render_streamlit_app() -> None:
    """Точка входу інтерактивного веб-звіту."""

    st.set_page_config(
        page_title="Аналіз спроб несанкціонованого доступу",
        layout="wide",
    )

    st.title("Аналітичний звіт щодо частоти спроб несанкціонованого доступу")
    st.caption(
        "Курсова робота з дисципліни «Алгоритмізація та програмування» — "
        "інтерактивний дашборд на базі Streamlit."
    )

    with st.sidebar:
        st.header("Параметри генерації")
        n_events = st.slider("Кількість подій", 1000, 20000, 6000, step=500)
        days = st.slider("Період спостереження (днів)", 7, 60, 30)
        seed = st.number_input("Seed", min_value=0, value=42, step=1)
        window_minutes = st.slider("Вікно агрегації (хв)", 1, 60, 5)
        st.markdown("---")
        upload = st.file_uploader("Або завантажте CSV з логом", type=["csv"])

    if upload is not None:
        df = pd.read_csv(upload)
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df = df.sort_values("timestamp").reset_index(drop=True)
        st.success(f"Завантажено {len(df)} подій із файлу.")
        df, report, rates = analyze_uploaded(df, window_seconds=window_minutes * 60)
    else:
        df, report, rates = cached_synth_analytics(
            n=n_events, seed=int(seed), days=days,
            window_seconds=window_minutes * 60,
        )

    # --- ключові метрики ---
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Всього подій", f"{report.total_events:,}")
    c2.metric("Невдалих спроб", f"{report.failed_events:,}",
              f"{(report.failed_events / max(1, report.total_events)) * 100:.1f}%")
    c3.metric("Унікальних IP", f"{report.unique_ips:,}")
    c4.metric("Ентропія IP, біт", f"{report.entropy_ip:.2f}")

    st.markdown("### Часовий ряд активності")
    # Прорідження точок: для часових рядів понад 4000 точок беремо кожну k-ту,
    # щоб Altair-рендер не блокував браузер.
    step = max(1, len(rates) // 2000)
    ts_df = pd.DataFrame(
        {"час": df["timestamp"].iloc[::step], "частота": rates[::step]}
    )
    st.line_chart(ts_df.set_index("час"))

    st.caption(
        f"Поріг сплеску (99-й перцентиль) — {report.burst_threshold:.0f} спроб "
        f"за вікно {window_minutes} хв. Виявлено {len(report.anomaly_indices)} "
        f"аномальних точок (|z|>3)."
    )

    # --- розподіли ---
    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown("### Топ-15 IP-джерел")
        ip_df = pd.DataFrame(report.top_ips, columns=["IP", "Спроб"])
        st.dataframe(ip_df, use_container_width=True)
    with col_b:
        st.markdown("### Топ-15 атакованих логінів")
        user_df = pd.DataFrame(report.top_users, columns=["Логін", "Спроб"])
        st.dataframe(user_df, use_container_width=True)

    col_c, col_d = st.columns(2)
    with col_c:
        st.markdown("### Розподіл за годинами")
        hourly = pd.DataFrame(
            sorted(report.hourly_distribution.items()),
            columns=["година", "спроб"],
        ).set_index("година")
        st.bar_chart(hourly)
    with col_d:
        st.markdown("### Розподіл за днями тижня")
        order = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
        weekday = pd.DataFrame(
            [(d, report.weekday_distribution.get(d, 0)) for d in order],
            columns=["день", "спроб"],
        ).set_index("день")
        st.bar_chart(weekday)

    st.markdown("### Розподіл за сервісами та країнами")
    col_e, col_f = st.columns(2)
    with col_e:
        svc_df = pd.DataFrame(report.top_services, columns=["сервіс", "спроб"]).set_index("сервіс")
        st.bar_chart(svc_df)
    with col_f:
        ctry_df = pd.DataFrame(report.top_countries, columns=["країна", "спроб"]).set_index("країна")
        st.bar_chart(ctry_df)

    st.markdown("### Журнал подій (перші 200 рядків)")
    st.dataframe(df.head(200), use_container_width=True)

    @st.cache_data
    def _csv_bytes(frame: pd.DataFrame) -> bytes:
        return frame.to_csv(index=False).encode("utf-8")

    csv_bytes = _csv_bytes(df)
    st.download_button(
        "⬇️ Експорт журналу у CSV",
        data=csv_bytes,
        file_name="access_events.csv",
        mime="text/csv",
    )


# -----------------------------------------------------------------------------
# 7. Консольний режим (для запуску без Streamlit)
# -----------------------------------------------------------------------------

def run_console_report(out_dir: str = ".") -> None:
    """Запуск аналізу без UI — для перевірки коректності алгоритмів."""

    print("=" * 70)
    print("АНАЛІТИЧНИЙ ЗВІТ ЩОДО ЧАСТОТИ СПРОБ НЕСАНКЦІОНОВАНОГО ДОСТУПУ")
    print("=" * 70)

    events = generate_events(n=6000, seed=42, days=30)
    df = events_to_dataframe(events)
    report = build_report(df, window_seconds=300)

    print(f"\nЗгенеровано подій:        {report.total_events}")
    print(f"Невдалих спроб:           {report.failed_events} "
          f"({report.failed_events / report.total_events * 100:.2f} %)")
    print(f"Унікальних IP-джерел:     {report.unique_ips}")
    print(f"Унікальних логінів:       {report.unique_usernames}")
    print(f"Ентропія IP-джерел, біт:  {report.entropy_ip:.3f}")
    print(f"Поріг сплеску (P99):      {report.burst_threshold:.1f} спроб / 5 хв")
    print(f"Аномальних точок (|z|>3): {len(report.anomaly_indices)}")

    print("\nТоп-10 IP-джерел:")
    for ip, c in report.top_ips[:10]:
        print(f"  {ip:>15}  →  {c}")

    print("\nТоп-10 атакованих логінів:")
    for u, c in report.top_users[:10]:
        print(f"  {u:>15}  →  {c}")

    print("\nТоп сервісів:")
    for s, c in report.top_services:
        print(f"  {s:>10}  →  {c}")

    csv_path = os.path.join(out_dir, "access_events.csv")
    png_path = os.path.join(out_dir, "access_summary.png")
    save_csv(events, csv_path)
    save_summary_png(report, png_path)
    print(f"\nРезультати збережено: {csv_path}, {png_path}")


def main() -> None:
    """Точка входу. Якщо запущено через `streamlit run` — будує UI,
    інакше виводить консольний звіт."""
    try:
        # Streamlit задає прапорець у середовищі при запуску через `streamlit run`
        if os.environ.get("STREAMLIT_SERVER_RUN_ON_SAVE") is not None or _is_streamlit():
            render_streamlit_app()
        else:
            run_console_report(out_dir=os.path.dirname(os.path.abspath(__file__)) or ".")
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] Аналітичний модуль завершився з помилкою: {exc}")
        raise


def _is_streamlit() -> bool:
    """Евристика визначення, що ми працюємо всередині `streamlit run`."""
    try:
        from streamlit.runtime.scriptrunner import get_script_run_ctx  # type: ignore

        return get_script_run_ctx() is not None
    except Exception:  # noqa: BLE001
        return False


if __name__ == "__main__":
    main()
