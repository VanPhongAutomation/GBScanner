"""Zero-dependency live Braille/ASCII multi-series Trend engine & CSV recorder for GBScanner."""

from __future__ import annotations

import csv
import json
import math
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, IO, List, Optional, Tuple

TREND_RESET = "\x1b[0m"
TREND_DIM = "\x1b[2m"
TREND_GRID = "\x1b[90m"
TREND_COLORS: Tuple[str, ...] = (
    "\x1b[96m",  # Bright Cyan
    "\x1b[92m",  # Bright Green
    "\x1b[93m",  # Bright Yellow
    "\x1b[95m",  # Bright Magenta
    "\x1b[91m",  # Bright Red
    "\x1b[94m",  # Bright Blue
)
TREND_STYLES: Tuple[str, ...] = ("line", "area", "smooth", "braille")
TREND_WINDOWS: Tuple[int, ...] = (60, 120, 240, 500, 1000, 0)  # 0 = ALL
DATARECORD_DIR = "datarecord"

_TR_AREA_BLOCKS: Tuple[str, ...] = (" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█")

# Braille dot bitmasks indexed by [sub_y (0..3)][sub_x (0..1)]
_TR_BRAILLE_BITS: Tuple[Tuple[int, int], ...] = (
    (0x01, 0x08),
    (0x02, 0x10),
    (0x04, 0x20),
    (0x40, 0x80),
)

_TR_KV_NUM_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.\-]{0,31})\s*[:=]\s*([-+]?\d+(?:\.\d+)?)")


def _tr_utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _tr_fmt_num(val: float) -> str:
    if abs(val) >= 10000:
        return f"{val:.0f}"
    if abs(val) >= 100:
        return f"{val:.1f}"
    if abs(val) >= 1:
        return f"{val:.2f}"
    return f"{val:.3f}"


def _tr_flatten_json_numbers(obj: Any, prefix: str = "", depth: int = 0) -> List[Tuple[str, float]]:
    out: List[Tuple[str, float]] = []
    if depth > 2:
        return out
    if isinstance(obj, dict):
        # Put non-sequence/sensor fields before metadata keys like seq/status
        meta_keys = {"seq", "id", "index", "status", "status_code", "code"}
        ordered_keys = [k for k in obj.keys() if str(k).lower() not in meta_keys] + [
            k for k in obj.keys() if str(k).lower() in meta_keys
        ]
        for k in ordered_keys:
            v = obj[k]
            key_name = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, float)) and not math.isnan(v) and not math.isinf(v):
                out.append((key_name, float(v)))
            elif isinstance(v, dict):
                out.extend(_tr_flatten_json_numbers(v, key_name, depth + 1))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj[:8]):
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, float)) and not math.isnan(v) and not math.isinf(v):
                out.append((f"{prefix}[{idx}]" if prefix else f"[{idx}]", float(v)))
    return out


def extract_numeric_fields(text: str, prefix: str = "", max_fields: int = 8) -> List[Tuple[str, float]]:
    """
    Extract numeric (channel_name, float_value) pairs from scalar text, JSON payload, or key=value text.
    """
    raw = (text or "").strip()
    if not raw:
        return []

    # 1. Plain numeric scalar (e.g. "24.5", "-10")
    try:
        val = float(raw)
        if not math.isnan(val) and not math.isinf(val):
            return [(prefix or "value", val)]
    except ValueError:
        pass

    # 2. JSON object / array
    if raw.startswith(("{", "[")):
        try:
            parsed = json.loads(raw)
            items = _tr_flatten_json_numbers(parsed)
            if items:
                if prefix:
                    return [(f"{prefix}::{k}", v) for k, v in items[:max_fields]]
                return items[:max_fields]
        except Exception:
            pass

    # 3. Inline key=value or key:value tokens (e.g. "temp=25.4 hum=60")
    matches = _TR_KV_NUM_RE.findall(raw)
    if matches:
        res: List[Tuple[str, float]] = []
        seen = set()
        for k, v_s in matches:
            if k in seen:
                continue
            seen.add(k)
            try:
                v = float(v_s)
                if not math.isnan(v) and not math.isinf(v):
                    name = f"{prefix}::{k}" if prefix else k
                    res.append((name, v))
            except ValueError:
                pass
            if len(res) >= max_fields:
                break
        if res:
            return res

    return []


class TrendChannel:
    """Single live numeric time-series channel."""

    def __init__(self, name: str, color: str, max_points: int = 2000) -> None:
        self.name = name
        self.color = color
        self.points: Deque[Tuple[float, float]] = deque(maxlen=max_points)
        self.enabled: bool = True

    def append(self, mono_ts: float, value: float) -> None:
        self.points.append((mono_ts, value))

    @property
    def sample_count(self) -> int:
        return len(self.points)

    @property
    def last_value(self) -> Optional[float]:
        return self.points[-1][1] if self.points else None

    @property
    def delta(self) -> Optional[float]:
        if len(self.points) < 2:
            return None
        return self.points[-1][1] - self.points[-2][1]

    def visible_slice(self, window: int = 0, offset: int = 0) -> Tuple[List[Tuple[float, float]], int, int, int]:
        """Return (points_slice, start_idx, end_idx, total_len) for pan/zoom windowing."""
        pts_all = list(self.points)
        total = len(pts_all)
        if total == 0:
            return [], 0, 0, 0
        if window <= 0 or total <= window:
            return pts_all, 0, total, total
        max_off = max(0, total - window)
        eff_off = max(0, min(offset, max_off))
        end_i = total - eff_off
        start_i = max(0, end_i - window)
        return pts_all[start_i:end_i], start_i, end_i, total

    def stats(
        self, window: int = 0, offset: int = 0
    ) -> Tuple[Optional[float], Optional[float], Optional[float], Optional[float]]:
        """Return (last, min, avg, max) over the visible window (0 = all points)."""
        pts, _, _, _ = self.visible_slice(window=window, offset=offset)
        if not pts:
            return None, None, None, None
        vals = [v for _, v in pts]
        return vals[-1], min(vals), sum(vals) / len(vals), max(vals)


class TrendSession:
    """Thread-safe multi-series live Trend buffer + real-time CSV recorder (datarecord/) + CSV playback."""

    def __init__(
        self,
        protocol: str = "generic",
        title: str = "Live Trend",
        window_size: int = 120,
        style: str = "line",
        max_channels: int = 6,
        max_points: int = 2000,
        record_dir: str = DATARECORD_DIR,
        is_playback: bool = False,
        source_csv_path: Optional[str] = None,
    ) -> None:
        self.protocol = protocol
        self.title = title
        self.window_size = window_size if window_size in TREND_WINDOWS else 120
        self.style = style if style in TREND_STYLES else "line"
        self.max_channels = max(1, max_channels)
        self.max_points = max(200, max_points)
        self.record_dir = record_dir
        self.is_playback = is_playback
        self.source_csv_path = source_csv_path

        self.paused: bool = False
        self.view_offset: int = 0
        self.y_min_fixed: Optional[float] = None
        self.y_max_fixed: Optional[float] = None
        self.channel_filter: List[str] = []
        self.scale_factor: float = 1.0
        self.modbus_signed: bool = False

        self._lock = threading.RLock()
        self._channels: Dict[str, TrendChannel] = {}
        self._channel_order: List[str] = []
        self._total_samples: int = 0

        # CSV Recorder state
        self._recording: bool = False
        self._record_filepath: Optional[str] = None
        self._record_file: Optional[IO[str]] = None
        self._record_writer: Optional[Any] = None
        self._record_started_mono: Optional[float] = None
        self._record_cols: List[str] = []
        self._record_rows: int = 0
        self._record_cache: List[Tuple[str, float, Dict[str, float]]] = []

    @property
    def is_recording(self) -> bool:
        with self._lock:
            return self._recording

    @property
    def record_filepath(self) -> Optional[str]:
        with self._lock:
            return self._record_filepath

    @property
    def record_rows(self) -> int:
        with self._lock:
            return self._record_rows

    @property
    def record_elapsed_sec(self) -> float:
        with self._lock:
            if not self._recording or self._record_started_mono is None:
                return 0.0
            return max(0.0, time.monotonic() - self._record_started_mono)

    @property
    def total_samples(self) -> int:
        with self._lock:
            return self._total_samples

    def get_channels(self) -> List[TrendChannel]:
        with self._lock:
            return [self._channels[n] for n in self._channel_order if n in self._channels]

    def _matches_filter(self, name: str) -> bool:
        if not self.channel_filter:
            return True
        low = name.lower()
        for tok in self.channel_filter:
            t = tok.lower()
            if low == t or t in low:
                return True
            # Support short Modbus address matching: filter "0" matches "HR[0]" / "IR[0]" / "CO[0]" / "DI[0]"
            if t.isdigit() and f"[{t}]" in low:
                return True
        return False

    def set_channel_filter(self, spec: str) -> List[str]:
        raw = (spec or "").strip()
        with self._lock:
            if not raw:
                self.channel_filter = []
                for ch in self._channels.values():
                    ch.enabled = True
                return []
            tokens = [p.strip() for p in raw.replace(";", ",").split(",") if p.strip()]
            self.channel_filter = tokens
            # Keep matching existing channels enabled and hide non-matching ones
            for name, ch in self._channels.items():
                ch.enabled = self._matches_filter(name)
            return list(tokens)

    def clear_samples(self) -> None:
        with self._lock:
            self._channels.clear()
            self._channel_order.clear()
            self._total_samples = 0
            self.view_offset = 0

    def max_channel_samples(self) -> int:
        with self._lock:
            return max((ch.sample_count for ch in self._channels.values() if ch.enabled), default=0)

    def pan_view(self, delta: int) -> int:
        """Pan visible window left (delta < 0 -> older) or right (delta > 0 -> newer). Returns new offset."""
        with self._lock:
            total = self.max_channel_samples()
            if self.window_size <= 0 or total <= self.window_size:
                self.view_offset = 0
                return 0
            max_off = total - self.window_size
            # Moving left into history increases offset from right edge
            self.view_offset = max(0, min(max_off, self.view_offset - delta))
            return self.view_offset

    def pan_to_start(self) -> int:
        with self._lock:
            total = self.max_channel_samples()
            if self.window_size <= 0 or total <= self.window_size:
                self.view_offset = 0
            else:
                self.view_offset = total - self.window_size
            return self.view_offset

    def pan_to_end(self) -> int:
        with self._lock:
            self.view_offset = 0
            return 0

    def toggle_channel(self, index: int) -> Optional[str]:
        with self._lock:
            if 0 <= index < len(self._channel_order):
                ch = self._channels[self._channel_order[index]]
                ch.enabled = not ch.enabled
                return ch.name
            return None

    def set_y_bounds(self, y_min: Optional[float], y_max: Optional[float]) -> None:
        if y_min is not None and y_max is not None and y_min >= y_max:
            raise ValueError("Y min must be strictly less than Y max.")
        with self._lock:
            self.y_min_fixed = y_min
            self.y_max_fixed = y_max

    def add_sample(
        self,
        values: Dict[str, float],
        timestamp_iso: Optional[str] = None,
        mono_ts: Optional[float] = None,
    ) -> None:
        """Ingest one timestamped sample dict ({channel_name: numeric_value})."""
        if not values:
            return
        now_m = mono_ts if mono_ts is not None else time.monotonic()
        ts_iso = timestamp_iso or _tr_utc_now_iso()

        with self._lock:
            filtered: Dict[str, float] = {}
            for name, raw_val in values.items():
                if not isinstance(raw_val, (int, float)) or math.isnan(raw_val) or math.isinf(raw_val):
                    continue
                if not self._matches_filter(name):
                    continue
                if name not in self._channels:
                    if len(self._channel_order) >= self.max_channels:
                        continue
                    color = TREND_COLORS[len(self._channel_order) % len(TREND_COLORS)]
                    self._channels[name] = TrendChannel(name=name, color=color, max_points=self.max_points)
                    self._channel_order.append(name)
                filtered[name] = float(raw_val)

            if not filtered:
                return

            if not self.paused:
                for name, val in filtered.items():
                    self._channels[name].append(now_m, val)
                self._total_samples += 1

            # Always record to CSV when recording is active (even if visual display is paused)
            if self._recording:
                self._write_record_row(ts_iso, now_m, filtered)

    def start_record(self, record_dir: Optional[str] = None, filename_prefix: Optional[str] = None) -> str:
        """Start recording live trend samples into `<record_dir>/trend_<protocol>_YYYYMMDD_HHMMSS.csv`."""
        with self._lock:
            if self._recording and self._record_filepath:
                return self._record_filepath

            target_dir = (record_dir or self.record_dir or DATARECORD_DIR).strip() or DATARECORD_DIR
            os.makedirs(target_dir, exist_ok=True)
            prefix = re.sub(r"[^A-Za-z0-9_\-]+", "_", (filename_prefix or self.protocol or "trend").strip().lower())
            stamp = time.strftime("%Y%m%d_%H%M%S")
            base = os.path.join(target_dir, f"trend_{prefix}_{stamp}.csv")
            filepath = base
            suffix = 1
            while os.path.exists(filepath):
                filepath = os.path.join(target_dir, f"trend_{prefix}_{stamp}_{suffix}.csv")
                suffix += 1

            self._record_filepath = filepath
            self._record_started_mono = time.monotonic()
            self._record_rows = 0
            self._record_cache = []
            self._record_cols = [n for n in self._channel_order if self._channels[n].enabled]
            self._record_file = open(filepath, "w", encoding="utf-8", newline="")
            self._record_writer = csv.writer(self._record_file)
            if self._record_cols:
                self._record_writer.writerow(["timestamp", "elapsed_sec"] + self._record_cols)
                self._record_file.flush()
            self._recording = True
            return filepath

    def _rewrite_record_with_expanded_cols(self) -> None:
        if not self._record_filepath:
            return
        if self._record_file is not None:
            try:
                self._record_file.close()
            except OSError:
                pass
        f = open(self._record_filepath, "w", encoding="utf-8", newline="")
        w = csv.writer(f)
        w.writerow(["timestamp", "elapsed_sec"] + self._record_cols)
        for ts_iso, elapsed, vals in self._record_cache:
            row = [ts_iso, f"{elapsed:.3f}"] + [vals.get(c, "") for c in self._record_cols]
            w.writerow(row)
        f.flush()
        self._record_file = f
        self._record_writer = w

    def _write_record_row(self, ts_iso: str, now_m: float, values: Dict[str, float]) -> None:
        if not self._recording or self._record_file is None or self._record_writer is None:
            return
        elapsed = max(0.0, now_m - (self._record_started_mono or now_m))
        active_vals = {
            k: v for k, v in values.items() if k in self._channels and self._channels[k].enabled
        }
        if not active_vals:
            return

        new_cols = [k for k in active_vals.keys() if k not in self._record_cols]
        self._record_cache.append((ts_iso, elapsed, dict(active_vals)))
        self._record_rows += 1

        if new_cols:
            was_empty = len(self._record_cols) == 0
            self._record_cols.extend(new_cols)
            if was_empty and self._record_rows == 1:
                self._record_writer.writerow(["timestamp", "elapsed_sec"] + self._record_cols)
                row = [ts_iso, f"{elapsed:.3f}"] + [active_vals.get(c, "") for c in self._record_cols]
                self._record_writer.writerow(row)
                self._record_file.flush()
            else:
                self._rewrite_record_with_expanded_cols()
        else:
            row = [ts_iso, f"{elapsed:.3f}"] + [active_vals.get(c, "") for c in self._record_cols]
            self._record_writer.writerow(row)
            self._record_file.flush()

    def stop_record(self) -> Tuple[Optional[str], int]:
        """Stop recording and finalize the CSV file. Returns (filepath, row_count)."""
        with self._lock:
            if not self._recording:
                return self._record_filepath, self._record_rows
            fp = self._record_filepath
            rows = self._record_rows
            if self._record_file is not None:
                try:
                    # Write header even if 0 rows so the file is valid CSV
                    if rows == 0 and not self._record_cols:
                        self._record_writer.writerow(["timestamp", "elapsed_sec"])
                    self._record_file.flush()
                    self._record_file.close()
                except OSError:
                    pass
            self._record_file = None
            self._record_writer = None
            self._recording = False
            self._record_cache.clear()
            return fp, rows


def _tr_resample_linear(vals: List[float], target_len: int) -> List[float]:
    """Resample series to exact `target_len` columns via linear interpolation (fills full plot width smoothly)."""
    n = len(vals)
    if n == 0 or target_len <= 0:
        return []
    if n == 1:
        return [vals[0]] * target_len
    if target_len == 1:
        return [vals[-1]]
    out: List[float] = []
    scale = (n - 1) / float(target_len - 1)
    for x in range(target_len):
        pos = x * scale
        i0 = int(pos)
        i1 = min(n - 1, i0 + 1)
        frac = pos - i0
        out.append(vals[i0] + (vals[i1] - vals[i0]) * frac)
    return out


def _tr_resample_catmull_rom(vals: List[float], target_len: int) -> List[float]:
    """Smooth Catmull-Rom cubic spline interpolation across `target_len` sub-pixels."""
    n = len(vals)
    if n <= 2 or target_len <= 1:
        return _tr_resample_linear(vals, target_len)
    out: List[float] = []
    scale = (n - 1) / float(target_len - 1)
    for x in range(target_len):
        pos = x * scale
        i1 = min(n - 2, int(pos))
        t = pos - i1
        p0 = vals[max(0, i1 - 1)]
        p1 = vals[i1]
        p2 = vals[min(n - 1, i1 + 1)]
        p3 = vals[min(n - 1, i1 + 2)]
        t2 = t * t
        t3 = t2 * t
        v = 0.5 * (
            (2.0 * p1)
            + (-p0 + p2) * t
            + (2.0 * p0 - 5.0 * p1 + 4.0 * p2 - p3) * t2
            + (-p0 + 3.0 * p1 - 3.0 * p2 + p3) * t3
        )
        # Clamp overshoot strictly to local neighbors so spikes never distort axes
        lo, hi = (p1, p2) if p1 <= p2 else (p2, p1)
        v = max(lo, min(hi, v))
        out.append(v)
    return out


def _tr_draw_line_braille(
    bits: List[List[int]],
    colors: List[List[str]],
    x0: int,
    y0: int,
    x1: int,
    y1: int,
    color: str,
    px_w: int,
    px_h: int,
    thick: bool = False,
) -> None:
    """Draw a continuous Bresenham line onto a 2x4 Braille sub-pixel grid (optionally 2-dot bold)."""
    dx = abs(x1 - x0)
    dy = -abs(y1 - y0)
    sx = 1 if x0 < x1 else -1
    sy = 1 if y0 < y1 else -1
    err = dx + dy
    cx, cy = x0, y0
    while True:
        if 0 <= cx < px_w and 0 <= cy < px_h:
            bits[cy // 4][cx // 2] |= _TR_BRAILLE_BITS[cy % 4][cx % 2]
            colors[cy // 4][cx // 2] = color
            if thick:
                ny = cy + 1 if (cy + 1) < px_h else max(0, cy - 1)
                bits[ny // 4][cx // 2] |= _TR_BRAILLE_BITS[ny % 4][cx % 2]
                colors[ny // 4][cx // 2] = color
        if cx == x1 and cy == y1:
            break
        e2 = 2 * err
        if e2 >= dy:
            err += dy
            cx += sx
        if e2 <= dx:
            err += dx
            cy += sy


def _tr_compose_plot_rows(
    chars: List[List[str]],
    colors: List[List[str]],
    tick_rows: set,
    plot_w: int,
    plot_h: int,
) -> List[str]:
    """Flatten char+color 2D canvas into ANSI strings with subtle horizontal gridlines on tick rows."""
    plot_rows: List[str] = []
    for ry in range(plot_h):
        is_grid = ry in tick_rows
        row_parts: List[str] = []
        cur_col = ""
        for rx in range(plot_w):
            c = chars[ry][rx]
            col = colors[ry][rx]
            if c == " ":
                if is_grid:
                    if cur_col != TREND_GRID:
                        row_parts.append(TREND_GRID)
                        cur_col = TREND_GRID
                    row_parts.append("┄")
                else:
                    if cur_col:
                        row_parts.append(TREND_RESET)
                        cur_col = ""
                    row_parts.append(" ")
            else:
                if col != cur_col:
                    row_parts.append(col)
                    cur_col = col
                row_parts.append(c)
        if cur_col:
            row_parts.append(TREND_RESET)
        plot_rows.append("".join(row_parts))
    return plot_rows


def render_trend_chart(session: TrendSession, width: int, height: int) -> List[str]:
    """
    Render a smooth multi-series chart ('line', 'area', 'smooth', or 'braille') sized to `width` x `height`.
    """
    width = max(36, width)
    height = max(6, height)
    y_label_w = 10  # e.g. " 100.00 ┤"
    plot_w = max(12, width - y_label_w)
    plot_h = max(4, height - 2)  # bottom axis + x-label row

    channels = [ch for ch in session.get_channels() if ch.enabled]
    win = session.window_size

    # Collect visible data per channel (respecting zoom window + pan offset)
    series_data: List[Tuple[TrendChannel, List[float], List[float]]] = []
    all_vals: List[float] = []
    max_len = 0
    vis_start = 0
    vis_end = 0
    total_pts = 0
    for ch in channels:
        pts, s_i, e_i, tot = ch.visible_slice(window=win, offset=session.view_offset)
        if pts:
            ts_list = [t for t, _ in pts]
            val_list = [v for _, v in pts]
            series_data.append((ch, ts_list, val_list))
            all_vals.extend(val_list)
            if len(val_list) > max_len:
                max_len = len(val_list)
            if tot > total_pts:
                total_pts = tot
                vis_start = s_i
                vis_end = e_i

    if session.y_min_fixed is not None and session.y_max_fixed is not None:
        y_min, y_max = session.y_min_fixed, session.y_max_fixed
    elif all_vals:
        y_min, y_max = min(all_vals), max(all_vals)
        if abs(y_max - y_min) < 1e-9:
            pad = max(1.0, abs(y_min) * 0.1)
            y_min -= pad
            y_max += pad
        else:
            pad = (y_max - y_min) * 0.08
            y_min -= pad
            y_max += pad
    else:
        y_min, y_max = 0.0, 100.0

    y_span = max(1e-9, y_max - y_min)

    # Determine Y-axis tick rows upfront so faint horizontal gridlines align with labels
    tick_rows = {0, plot_h - 1}
    if plot_h >= 6:
        tick_rows.add(plot_h // 2)
    if plot_h >= 10:
        tick_rows.add(plot_h // 4)
        tick_rows.add((plot_h * 3) // 4)

    style = session.style if session.style in TREND_STYLES else "line"

    if style == "line":
        # Continuous rounded box-drawing line chart (─ │ ╭ ╮ ╰ ╯)
        chars: List[List[str]] = [[" "] * plot_w for _ in range(plot_h)]
        colors: List[List[str]] = [[""] * plot_w for _ in range(plot_h)]

        # Draw in reverse so Channel #1 always renders cleanly on top on overlaps
        for ch, _ts_list, vals in reversed(series_data):
            sampled = _tr_resample_linear(vals, plot_w)
            rows_y = [
                int(round((1.0 - max(0.0, min(1.0, (v - y_min) / y_span))) * (plot_h - 1)))
                for v in sampled
            ]
            for x in range(plot_w):
                y = rows_y[x]
                y_next = rows_y[x + 1] if (x + 1) < plot_w else y
                if y == y_next:
                    chars[y][x] = "─"
                    colors[y][x] = ch.color
                elif y_next < y:
                    # Going UP
                    chars[y][x] = "╯"
                    colors[y][x] = ch.color
                    for ry in range(y_next + 1, y):
                        chars[ry][x] = "│"
                        colors[ry][x] = ch.color
                    chars[y_next][x] = "╭"
                    colors[y_next][x] = ch.color
                else:
                    # Going DOWN
                    chars[y][x] = "╮"
                    colors[y][x] = ch.color
                    for ry in range(y + 1, y_next):
                        chars[ry][x] = "│"
                        colors[ry][x] = ch.color
                    chars[y_next][x] = "╰"
                    colors[y_next][x] = ch.color

        plot_rows = _tr_compose_plot_rows(chars, colors, tick_rows, plot_w, plot_h)

    elif style == "area":
        # High-resolution 8-sublevel filled block area chart (▁▂▃▄▅▆▇█), depth-sorted per column
        chars = [[" "] * plot_w for _ in range(plot_h)]
        colors = [[""] * plot_w for _ in range(plot_h)]
        total_sub = plot_h * 8

        col_heights: List[List[Tuple[int, str]]] = [[] for _ in range(plot_w)]
        for ch, _ts_list, vals in series_data:
            sampled = _tr_resample_linear(vals, plot_w)
            for x, v in enumerate(sampled):
                fy = max(0.0, min(1.0, (v - y_min) / y_span))
                sub_h = int(round(fy * total_sub))
                if sub_h == 0 and fy > 0.0:
                    sub_h = 1
                col_heights[x].append((sub_h, ch.color))

        for x in range(plot_w):
            # Paint tallest series first, shorter series on top so all channels remain visible
            layers = sorted(col_heights[x], key=lambda item: item[0], reverse=True)
            for sub_h, col in layers:
                if sub_h <= 0:
                    continue
                for ry in range(plot_h - 1, -1, -1):
                    row_from_bottom = (plot_h - 1) - ry
                    rem = sub_h - row_from_bottom * 8
                    if rem <= 0:
                        break
                    chars[ry][x] = "█" if rem >= 8 else _TR_AREA_BLOCKS[rem]
                    colors[ry][x] = col

        plot_rows = _tr_compose_plot_rows(chars, colors, tick_rows, plot_w, plot_h)

    else:
        # 'smooth' (Catmull-Rom 2-dot bold Braille) or 'braille' (classic 1-dot crisp Braille)
        is_smooth = style == "smooth"
        px_w = plot_w * 2
        px_h = plot_h * 4
        bits: List[List[int]] = [[0] * plot_w for _ in range(plot_h)]
        b_colors: List[List[str]] = [[""] * plot_w for _ in range(plot_h)]

        for ch, _ts_list, vals in reversed(series_data):
            if not vals:
                continue
            sampled = _tr_resample_catmull_rom(vals, px_w) if is_smooth else _tr_resample_linear(vals, px_w)
            prev_x = 0
            prev_y = int(round((1.0 - max(0.0, min(1.0, (sampled[0] - y_min) / y_span))) * (px_h - 1)))
            _tr_draw_line_braille(bits, b_colors, prev_x, prev_y, prev_x, prev_y, ch.color, px_w, px_h, thick=is_smooth)
            for px in range(1, len(sampled)):
                fy = max(0.0, min(1.0, (sampled[px] - y_min) / y_span))
                py = int(round((1.0 - fy) * (px_h - 1)))
                _tr_draw_line_braille(bits, b_colors, prev_x, prev_y, px, py, ch.color, px_w, px_h, thick=is_smooth)
                prev_x, prev_y = px, py

        chars = [
            [chr(0x2800 | bits[ry][rx]) if bits[ry][rx] else " " for rx in range(plot_w)]
            for ry in range(plot_h)
        ]
        plot_rows = _tr_compose_plot_rows(chars, b_colors, tick_rows, plot_w, plot_h)

    # Build Y-axis ticks + combine with plot rows
    lines: List[str] = []
    for ry in range(plot_h):
        if ry in tick_rows:
            frac = 1.0 - (ry / max(1, plot_h - 1))
            y_val = y_min + frac * y_span
            lbl = _tr_fmt_num(y_val)[:8].rjust(8)
            axis = f"{TREND_DIM}{lbl} ┤{TREND_RESET}"
        else:
            axis = f"{TREND_DIM}{' ' * 8} │{TREND_RESET}"
        lines.append(axis + plot_rows[ry])

    # Bottom X-axis line
    lines.append(f"{TREND_DIM}{' ' * 8} └{'─' * plot_w}{TREND_RESET}")

    # X-axis footer labels (time span or sample range)
    win_lbl = "ALL" if win <= 0 else str(win)
    if session.is_playback and total_pts > 0:
        left_lbl = f"#{vis_start + 1}"
        mid_lbl = f"rows {vis_start + 1}..{vis_end} / {total_pts} (win={win_lbl})"
        right_lbl = f"#{vis_end}"
        if series_data:
            t0 = min(ts[0] for _, ts, _ in series_data)
            t1 = max(ts[-1] for _, ts, _ in series_data)
            if t1 > t0:
                left_lbl = f"t={t0:.1f}s"
                right_lbl = f"t={t1:.1f}s"
    else:
        left_lbl = f"-{max_len} pts" if max_len else f"-{win_lbl} pts"
        mid_lbl = f"samples: {max_len}/{win_lbl}" if session.view_offset == 0 else f"rows {vis_start + 1}..{vis_end}/{total_pts}"
        right_lbl = "now" if session.view_offset == 0 else f"-{session.view_offset} pts"
        if series_data and session.view_offset == 0:
            first_ts = min(ts[0] for _, ts, _ in series_data)
            last_ts = max(ts[-1] for _, ts, _ in series_data)
            span_s = max(0.0, last_ts - first_ts)
            if span_s >= 1.0:
                left_lbl = f"-{span_s:.0f}s"

    gap1 = max(1, (plot_w - len(left_lbl) - len(mid_lbl) - len(right_lbl)) // 2)
    gap2 = max(1, plot_w - len(left_lbl) - gap1 - len(mid_lbl) - len(right_lbl))
    x_row = (" " * y_label_w) + f"{TREND_DIM}{left_lbl}{' ' * gap1}{mid_lbl}{' ' * gap2}{right_lbl}{TREND_RESET}"
    lines.append(x_row)
    return lines


_TR_CSV_SKIP_COLS = {
    "timestamp",
    "elapsed_sec",
    "elapsed",
    "time",
    "date",
    "datetime",
    "seq",
    "cycle",
    "packet",
    "index",
    "id",
}


def _tr_parse_iso_ts(raw: str) -> Optional[float]:
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def list_trend_csv_files(record_dir: str = DATARECORD_DIR) -> List[Dict[str, Any]]:
    """List recorded CSV files in `record_dir` sorted newest-first."""
    target = (record_dir or DATARECORD_DIR).strip() or DATARECORD_DIR
    if not os.path.isdir(target):
        return []
    items: List[Dict[str, Any]] = []
    try:
        for name in os.listdir(target):
            if not name.lower().endswith(".csv"):
                continue
            full = os.path.join(target, name)
            if not os.path.isfile(full):
                continue
            try:
                st = os.stat(full)
                mtime = st.st_mtime
                size_b = st.st_size
            except OSError:
                continue
            items.append(
                {
                    "name": name,
                    "path": full,
                    "size_bytes": size_b,
                    "mtime": mtime,
                    "mtime_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime)),
                }
            )
    except OSError:
        return []
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


def load_trend_from_csv(filepath: str, max_channels: int = 12) -> TrendSession:
    """
    Load a recorded or exported CSV file into a playback TrendSession.
    Auto-detects numeric data columns and time axis (`elapsed_sec` or ISO `timestamp`).
    """
    path = (filepath or "").strip().strip('"').strip("'")
    if not path:
        raise ValueError("CSV file path cannot be empty.")
    if not os.path.isfile(path):
        raise ValueError(f"CSV file not found: {path}")

    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        rows = list(reader)

    if len(rows) < 2:
        raise ValueError("CSV file has no data rows to plot.")

    raw_headers = [h.strip() for h in rows[0]]
    headers: List[str] = []
    seen_h: Dict[str, int] = {}
    for idx, h in enumerate(raw_headers):
        base = h or f"col_{idx + 1}"
        cnt = seen_h.get(base, 0)
        seen_h[base] = cnt + 1
        headers.append(base if cnt == 0 else f"{base}_{cnt + 1}")

    data_rows = [r for r in rows[1:] if any(c.strip() for c in r)]
    if not data_rows:
        raise ValueError("CSV file contains only empty rows.")

    elapsed_idx: Optional[int] = None
    ts_idx: Optional[int] = None
    for idx, h in enumerate(headers):
        hl = h.lower()
        if elapsed_idx is None and hl in ("elapsed_sec", "elapsed", "elapsed_s"):
            elapsed_idx = idx
        elif ts_idx is None and hl in ("timestamp", "time", "datetime"):
            ts_idx = idx

    # Discover numeric columns (skipping pure time/index columns)
    numeric_cols: List[Tuple[int, str]] = []
    for idx, h in enumerate(headers):
        if h.lower() in _TR_CSV_SKIP_COLS:
            continue
        has_num = False
        for r in data_rows[:200]:
            if idx >= len(r):
                continue
            cell = r[idx].strip()
            if not cell or cell.lower() in ("true", "false", "nan", "inf", "-inf"):
                continue
            try:
                val = float(cell)
                if not math.isnan(val) and not math.isinf(val):
                    has_num = True
                    break
            except ValueError:
                continue
        if has_num:
            numeric_cols.append((idx, h))
            if len(numeric_cols) >= max_channels:
                break

    if not numeric_cols:
        raise ValueError("No numeric data columns found in CSV file.")

    # Parse timestamps + numeric rows
    base_ts: Optional[float] = None
    parsed_rows: List[Tuple[float, str, Dict[str, float]]] = []
    for r_idx, r in enumerate(data_rows):
        t_val: Optional[float] = None
        ts_raw = r[ts_idx].strip() if (ts_idx is not None and ts_idx < len(r)) else ""
        if elapsed_idx is not None and elapsed_idx < len(r):
            try:
                t_val = float(r[elapsed_idx].strip())
            except ValueError:
                t_val = None
        if t_val is None and ts_raw:
            epoch = _tr_parse_iso_ts(ts_raw)
            if epoch is not None:
                if base_ts is None:
                    base_ts = epoch
                t_val = max(0.0, epoch - base_ts)
        if t_val is None:
            t_val = float(r_idx)

        vals: Dict[str, float] = {}
        for c_idx, c_name in numeric_cols:
            if c_idx >= len(r):
                continue
            cell = r[c_idx].strip()
            if not cell or cell.lower() in ("true", "false"):
                continue
            try:
                v = float(cell)
                if not math.isnan(v) and not math.isinf(v):
                    vals[c_name] = v
            except ValueError:
                continue
        if vals:
            parsed_rows.append((t_val, ts_raw, vals))

    if not parsed_rows:
        raise ValueError("CSV file has no valid numeric sample rows.")

    n_rows = len(parsed_rows)
    init_win = 0 if n_rows <= 500 else 240
    session = TrendSession(
        protocol="csv",
        title=f"CSV Trend: {os.path.basename(path)}",
        window_size=init_win,
        style="line",
        max_channels=max(6, len(numeric_cols)),
        max_points=max(2000, n_rows + 10),
        is_playback=True,
        source_csv_path=path,
    )
    for t_val, ts_raw, vals in parsed_rows:
        session.add_sample(vals, timestamp_iso=ts_raw or None, mono_ts=t_val)
    return session
