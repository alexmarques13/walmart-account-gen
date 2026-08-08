"""Human-grade mouse simulation powered by the cursory trajectory factory."""
from __future__ import annotations

import asyncio
import json
import math
import random
import statistics
import time
from dataclasses import dataclass
from typing import Optional, Tuple, Union

from cursory import Point, generate_trajectory
from patchright._impl._api_structures import FloatRect
from patchright.async_api import ElementHandle, Locator, Page, Frame

from utils.custom_log_format import logger
from utils.root import get_project_root
from utils.structs import TaskInfo
from utils.tools import WAIT_MINUTES, MODE

LOG = logger(name='HUMAN MOUSE')
recorded_paths = {}
try:
    with open(f'{get_project_root()}/utils/recorded_paths.py', 'r') as f:
        recorded_paths = json.load(f)
except Exception:
    pass
LocatorLike = Union[str, Locator, ElementHandle]
DEFAULT_FREQ = 60  # CDP cap ~50-80Hz; targeting 60 keeps late-frame skip low
DEFAULT_FREQ_RANDOMIZER = 1
DEFAULT_OFFSET_RADIUS = 18
DEFAULT_MARGIN = 32
DEFAULT_CLICK_HOLD = (0.045, 0.14)
DEFAULT_POST_CLICK_GAP = (0.08, 0.18)
DEFAULT_DRAG_SETTLE = (0.05, 0.25)
DEFAULT_POST_CLICK_MOVE_DISTANCE = (80.0, 220.0)
DEFAULT_POST_CLICK_MOVE_DELAY = (0.05, 0.25)
DEFAULT_POST_CLICK_MOVE_PROBABILITY = 0.95
# Hard ceiling on post-click drift distance. PX collector diff (FINDINGS.md)
# showed real users generate many MOUSEOUT events from their cursor leaving
# the clicked element en route to wherever — a 40px clamp was way too
# conservative and produced almost no element-boundary crossings.
POST_CLICK_MOVE_MAX_CLAMP = 320.0


def is_remote_mode() -> bool:
    return MODE == 'remote'


class HumanMouseAbort(RuntimeError):
    """Raised when the user requests abort (e.g. by pressing ESC)."""


@dataclass
class _ScreenTransform:
    """Maps Playwright viewport coordinates (CSS px) -> OS screen coordinates."""

    viewport_screen_x: float
    viewport_screen_y: float
    scale: float

    def to_screen(self, point: Point) -> tuple[int, int]:
        x, y = point
        return int((self.viewport_screen_x + x) * self.scale), int((self.viewport_screen_y + y) * self.scale)


def _clamp(value: float, min_value: float, max_value: float) -> float:
    return max(min_value, min(value, max_value))


@dataclass
class _Viewport:
    width: float
    height: float

    @property
    def safe_margin(self) -> float:
        return min(DEFAULT_MARGIN, self.width / 5, self.height / 5)


class HumanMouseController:
    """Generates realistic cursor trajectories for a Playwright Page."""

    def __init__(
        self,
        *,
        frequency: int = DEFAULT_FREQ,
        frequency_randomizer: int = DEFAULT_FREQ_RANDOMIZER,
        offset_radius: float = DEFAULT_OFFSET_RADIUS,
        use_os_mouse: bool = False,
        mirror_to_os_mouse: bool = False,
        abort_on_esc: bool = True,
        screen_transform_use_dpr: bool = True,
        log=None,
    ) -> None:
        self.task_info: TaskInfo | None = None
        self.log = log or LOG
        self.frequency = frequency
        self.frequency_randomizer = frequency_randomizer
        self.offset_radius = offset_radius
        self.use_os_mouse = use_os_mouse
        self.mirror_to_os_mouse = mirror_to_os_mouse
        self.abort_on_esc = abort_on_esc
        self.screen_transform_use_dpr = screen_transform_use_dpr
        self._page: Optional[Page] = None
        self._viewport: Optional[_Viewport] = None
        self._position: Optional[Point] = None
        self._screen_transform: Optional[_ScreenTransform] = None
        self._os_mouse = None

    def close(self) -> None:
        return

    async def bind_page(self, page: Page, *, reset_position: bool = False) -> None:
        if self._page is page and not reset_position:
            await self._refresh_viewport()
            return
        self._page = page
        await self._refresh_viewport(force=True)
        if reset_position or self._position is None:
            self._position = await self._seed_position()
            await self._emit_move(self._position)

    async def move_to_point(
        self,
        target: Point,
        locator_target: Optional[LocatorLike] = None,
        min_duration: Optional[float] = None,
    ) -> Point:
        await self._ensure_ready()
        start = self._position or target
        clamped_target = self._clamp_point(target)

        # Mid-trajectory pause (Probe A from FINDINGS follow-up): PX sees the
        # bot's mouse path as one continuous smooth burst because we emit
        # interpolated points across the whole trajectory at 90Hz. Real users
        # move the mouse in DISCRETE bursts separated by stillness, so PX only
        # catches start/end of each burst. To mimic that, on long moves we
        # occasionally split the trajectory: play it to a midway waypoint,
        # stop cold for a beat, then continue to the actual target. Chrome's
        # input coalescer should flush during the pause, giving PX a "two
        # separate bursts" signature instead of one connected curve.
        dist = math.hypot(clamped_target[0] - start[0], clamped_target[1] - start[1])
        # ABLATION: probability dropped from 0.5 to 0.0 to test whether the
        # mid-trajectory pause is what's triggering PX's flip at seq=32. If
        # responses stay variable-sized (no 1512b) with this disabled, the
        # mid-pause was the tell.
        if dist > 200 and random.random() < 0.0:
            # Midway point at 35-65% along the path, with a small perpendicular
            # nudge so the discontinuity isn't an obvious right-angle.
            t = random.uniform(0.35, 0.65)
            mid_x = start[0] + (clamped_target[0] - start[0]) * t + random.uniform(-40, 40)
            mid_y = start[1] + (clamped_target[1] - start[1]) * t + random.uniform(-40, 40)
            mid_point = self._clamp_point((mid_x, mid_y))
            await self._play_trajectory(start, mid_point, None, min_duration=None)
            self._position = mid_point
            await asyncio.sleep(random.uniform(0.4, 1.2))
            await self._play_trajectory(mid_point, clamped_target, locator_target, min_duration=min_duration)
        else:
            await self._play_trajectory(start, clamped_target, locator_target, min_duration=min_duration)

        self._position = clamped_target
        return clamped_target

    async def move_to_target(
        self,
        target: LocatorLike,
        timeout: int = WAIT_MINUTES * 60 * 1_000,
        min_duration: Optional[float] = None,
    ) -> Point:
        _, box = await self._resolve_target(target, timeout=timeout)
        point = self._choose_point(box)
        return await self.move_to_point(point, target, min_duration=min_duration)

    async def click(
        self,
        target: LocatorLike,
        *,
        button: str = "left",
        click_count: int = 1,
        hold_range: Tuple[float, float] = DEFAULT_CLICK_HOLD,
        post_move: bool = True,
        post_move_distance: Tuple[float, float] = DEFAULT_POST_CLICK_MOVE_DISTANCE,
        post_move_delay: Tuple[float, float] = DEFAULT_POST_CLICK_MOVE_DELAY,
        post_move_probability: float = DEFAULT_POST_CLICK_MOVE_PROBABILITY,
        min_duration: Optional[float] = 0.6,
    ) -> Point:
        await self._ensure_ready()
        point = await self.move_to_target(target, min_duration=min_duration)
        for click_index in range(click_count):
            await self._emit_down(button)
            await asyncio.sleep(random.uniform(*hold_range))
            await self._emit_up(button)
            if click_index < click_count - 1:
                await asyncio.sleep(random.uniform(*DEFAULT_POST_CLICK_GAP))

        # Optional post-click "drift" so we don't look perfectly stationary after clicking.
        # Only do this AFTER the final click to avoid breaking double-click timing.
        if post_move:
            await self._maybe_post_click_move(
                distance_range=post_move_distance,
                delay_range=post_move_delay,
                probability=post_move_probability,
            )
        return point
 
    async def click_point(
        self,
        point: Point,
        *,
        button: str = "left",
        hold_range: Tuple[float, float] = DEFAULT_CLICK_HOLD,
        post_move: bool = True,
        post_move_distance: Tuple[float, float] = DEFAULT_POST_CLICK_MOVE_DISTANCE,
        post_move_delay: Tuple[float, float] = DEFAULT_POST_CLICK_MOVE_DELAY,
        post_move_probability: float = DEFAULT_POST_CLICK_MOVE_PROBABILITY,
    ) -> Point:
        await self._ensure_ready()
        target = await self.move_to_point(point)
        await self._emit_down(button)
        await asyncio.sleep(random.uniform(*hold_range))
        await self._emit_up(button)

        if post_move:
            await self._maybe_post_click_move(
                distance_range=post_move_distance,
                delay_range=post_move_delay,
                probability=post_move_probability,
            )
        return target

    async def _maybe_post_click_move(
        self,
        *,
        distance_range: Tuple[float, float],
        delay_range: Tuple[float, float],
        probability: float,
    ) -> None:
        """After a click, optionally move the cursor a small random distance.

        This simulates the subtle repositioning humans do after clicking.
        """
        if not self._page:
            return
        if self._position is None:
            return
        try:
            probability = float(probability)
        except Exception:
            probability = DEFAULT_POST_CLICK_MOVE_PROBABILITY
        probability = _clamp(probability, 0.0, 1.0)
        if random.random() > probability:
            return

        min_d, max_d = distance_range
        min_d = max(0.0, float(min_d))
        max_d = max(min_d, float(max_d))
        max_d = min(max_d, POST_CLICK_MOVE_MAX_CLAMP)

        radius = random.uniform(min_d, max_d)
        angle = random.uniform(0.0, math.tau)
        dx = radius * math.cos(angle)
        dy = radius * math.sin(angle)
        new_point = (self._position[0] + dx, self._position[1] + dy)

        # Small pause before moving away.
        try:
            await asyncio.sleep(random.uniform(*delay_range))
        except Exception:
            await asyncio.sleep(random.uniform(*DEFAULT_POST_CLICK_MOVE_DELAY))

        # Use move_to_point so we keep the same trajectory/anti-robot logic.
        # Floor the duration so the drift doesn't whip across in 100ms — real
        # post-click cursor motion is slow/deliberate (the user has already
        # committed to the click and is just easing off the input).
        await self.move_to_point(new_point, min_duration=random.uniform(0.45, 0.9))

    async def drag(
        self,
        start_target: LocatorLike,
        *,
        offset: Optional[Point] = None,
        end_point: Optional[Point] = None,
        button: str = "left",
        duration: Optional[float] = None,
    ) -> Point:
        self.log.debug(f"drag; start - {start_target}. offset - {offset}. end point - {end_point}. duration - {duration}")
        await self._ensure_ready()
        start_point = await self.move_to_target(start_target)
        if offset and end_point:
            raise ValueError("Provide either offset or end_point, not both")
        target = end_point or (start_point[0] + (offset or (0, 0))[0], start_point[1] + (offset or (0, 0))[1])
        clamped_target = self._clamp_point(target)
        await self._emit_down(button)
        await self._play_trajectory(start_point, clamped_target, duration=duration)
        await asyncio.sleep(random.uniform(*DEFAULT_DRAG_SETTLE))
        await self._emit_up(button)
        self.log.debug(f"drag done.")
        self._position = clamped_target
        return clamped_target

    async def scroll_to(self, target: LocatorLike) -> bool:
        await self._ensure_ready()
        if isinstance(target, str):
            locator = self._page.locator(target)
        else:
            locator = target

        # --- DEBUG: DIAGNOSTIC HIT TEST ---
        # Instead of just returning True/False, we return a dict with details
        # about what is obstructing the element if it's not clickable.
        diagnostic = await locator.evaluate("""(el) => {
            const rect = el.getBoundingClientRect();
            const viewHeight = Math.max(document.documentElement.clientHeight, window.innerHeight);
            const viewWidth = Math.max(document.documentElement.clientWidth, window.innerWidth);

            const cx = rect.left + rect.width / 2;
            const cy = rect.top + rect.height / 2;

            // 1. Check Bounds
            if (rect.top < 0 || rect.left < 0 || rect.bottom > viewHeight || rect.right > viewWidth) {
                return {
                    status: 'OFF_SCREEN',
                    details: `Rect: [${rect.top.toFixed(0)}, ${rect.left.toFixed(0)}, ${rect.bottom.toFixed(0)}, ${rect.right.toFixed(0)}] View: [${viewWidth}x${viewHeight}]`
                };
            }

            // 2. Check Obstruction (Hit Test)
            const topElement = document.elementFromPoint(cx, cy);
            if (!topElement) return { status: 'NO_ELEMENT_AT_POINT', details: '' };

            const isSelf = (el === topElement || el.contains(topElement) || topElement.contains(el));

            if (isSelf) {
                return { status: 'OK', details: '' };
            } else {
                // Return details about what is blocking it
                let id = topElement.id ? '#' + topElement.id : '';
                let cls = topElement.className ? '.' + topElement.className.split(' ').join('.') : '';
                let tag = topElement.tagName;
                return { 
                    status: 'OBSTRUCTED', 
                    details: `Blocked by: ${tag}${id}${cls}`,
                    blocker_html: topElement.outerHTML.substring(0, 100)
                };
            }
        }""")

        if diagnostic['status'] == 'OK':
            # It is perfectly visible.
            return True

        self.log.debug(
            f"[SCROLL DEBUG] Target not ready. Status: {diagnostic['status']} | {diagnostic['details']} - [{self.task_info.email if self.task_info else 'NO_USER'}]")

        # 3. Scroll Loop
        prev_top = None

        for i in range(20):
            try:
                rect = await locator.evaluate("el => el.getBoundingClientRect()")
            except Exception:
                break

            view_height = self._viewport.height
            el_center_y = rect["top"] + rect["height"] / 2
            target_y = view_height / 2

            delta_y = el_center_y - target_y

            # STUCK CHECK: Did we actually move?
            if prev_top is not None:
                moved_px = abs(rect["top"] - prev_top)
                # If we commanded a scroll but pixels didn't change (< 1px)
                if moved_px < 1.0 and abs(delta_y) > 50:
                    self.log.debug(
                        f"[SCROLL DEBUG] STUCK DETECTED. Commanded scroll but page moved {moved_px}px. Breaking loop. - [{self.task_info.email if self.task_info else 'NO_USER'}]")
                    break
            prev_top = rect["top"]

            # Check if cleared
            if abs(delta_y) < (view_height * 0.35):  # Increased tolerance to 35%
                check_clear = await locator.evaluate("""(el) => {
                    const rect = el.getBoundingClientRect();
                    const cx = rect.left + rect.width / 2;
                    const cy = rect.top + rect.height / 2;
                    const topEl = document.elementFromPoint(cx, cy);
                    return (el === topEl || el.contains(topEl) || topEl.contains(el));
                }""")
                if check_clear:
                    self.log.debug(
                        f"[SCROLL DEBUG] Target cleared at delta {delta_y:.1f}. - [{self.task_info.email if self.task_info else 'NO_USER'}]")
                    return True

            # Scroll execution
            direction = 1 if delta_y > 0 else -1
            distance = abs(delta_y)
            step_size = max(100, min(distance * 0.8, 400))
            if distance < 50: step_size = distance

            current = step_size * direction
            await self._page.mouse.wheel(0, current)

            self.log.debug(
                f'[SCROLL LOOP {i}] DeltaY: {delta_y:.1f} | Scrolling: {current:.1f} | RectTop: {rect["top"]:.1f} - [{self.task_info.email if self.task_info else 'NO_USER'}]'
            )

            await asyncio.sleep(random.uniform(0.1, 0.25))
        return False

    # Helper needed because the original _resolve_target calls scroll_to, creating a cycle
    async def _resolve_target_structure(self, target: LocatorLike):
        if isinstance(target, str):
            locator = self._page.locator(target)
        else:
            locator = target
        return locator, None

    async def focus_and_type(
        self,
        target: LocatorLike,
        text: str,
        *,
        per_char_delay: Tuple[float, float] = (0.12, 0.26),
        clear: bool = False,
        timeout: float = 1_000
    ) -> None:
        await self._ensure_ready()

        if is_remote_mode():
            if isinstance(target, str):
                locator = self._page.locator(target)
            else:
                locator = target

            await locator.wait_for(state='visible', timeout=timeout)
            await locator.click(timeout=timeout)
            if clear:
                await locator.fill("")
            await asyncio.sleep(random.uniform(0.08, 0.2))
            await locator.type(text, delay=int(random.uniform(120, 260)), timeout=timeout)
            return

        locator, box = await self._resolve_target(target, timeout=timeout)

        # When humans click into text inputs, they typically aim closer to the
        # left side of the field (near where text starts), not dead-center.
        # This improves realism and reduces the "always centered" look.
        click_point = self._choose_typing_point(box)
        await self.move_to_point(click_point, target)
        await self._emit_down("left")
        await asyncio.sleep(random.uniform(*DEFAULT_CLICK_HOLD))
        await self._emit_up("left")
        if clear:
            await locator.fill("")
        for char in text:
            await asyncio.sleep(random.uniform(*per_char_delay))
            await locator.type(char, delay=0)

    async def _ensure_ready(self) -> None:
        if not self._page:
            raise RuntimeError("HumanMouseController is not bound to a Playwright page")
        if not self._viewport:
            await self._refresh_viewport(force=True)

        # If we are using OS-level input, ensure we can map viewport coords to
        # screen coords, and try to focus the window.
        if self.use_os_mouse:
            if self._screen_transform is None:
                raise RuntimeError("OS mouse mode requires a valid viewport->screen transform")
            await self._page.bring_to_front()

    async def _refresh_viewport(self, force: bool = False) -> None:
        if not self._page:
            return
        if self._viewport and not force:
            return
        metrics = await self._page.evaluate(
            """
            () => ({
                width: window.innerWidth || document.documentElement.clientWidth || 1920,
                height: window.innerHeight || document.documentElement.clientHeight || 1080,
                screenX: window.screenX || window.screenLeft || 0,
                screenY: window.screenY || window.screenTop || 0,
                outerWidth: window.outerWidth || (window.innerWidth || 0),
                outerHeight: window.outerHeight || (window.innerHeight || 0),
                innerWidth: window.innerWidth || 0,
                innerHeight: window.innerHeight || 0,
                devicePixelRatio: window.devicePixelRatio || 1,
            })
            """
        )
        self._viewport = _Viewport(width=float(metrics.get("width", 1920)), height=float(metrics.get("height", 1080)))
        self._screen_transform = self._compute_screen_transform(metrics)

    def _compute_screen_transform(self, metrics: dict) -> Optional[_ScreenTransform]:
        """Best-effort mapping from viewport coords to OS screen coords.

        Notes:
        - Playwright's `page.mouse.move(x, y)` uses viewport coordinates.
        - OS-level mouse APIs use absolute screen coordinates.
        - This mapping depends on window decorations and DPI scaling.
        """

        try:
            screen_x = float(metrics.get("screenX", 0.0))
            screen_y = float(metrics.get("screenY", 0.0))
            outer_w = float(metrics.get("outerWidth", 0.0))
            outer_h = float(metrics.get("outerHeight", 0.0))
            inner_w = float(metrics.get("innerWidth", 0.0))
            inner_h = float(metrics.get("innerHeight", 0.0))
            dpr = float(metrics.get("devicePixelRatio", 1.0))

            # Approximation: assume symmetric left/right borders.
            border_lr = max(0.0, (outer_w - inner_w) / 2.0)
            # Approximation: bottom border ~= left border.
            top_decoration = max(0.0, (outer_h - inner_h) - border_lr)

            viewport_screen_x = screen_x + border_lr
            viewport_screen_y = screen_y + top_decoration
            scale = dpr if self.screen_transform_use_dpr else 1.0
            return _ScreenTransform(viewport_screen_x=viewport_screen_x, viewport_screen_y=viewport_screen_y, scale=scale)
        except Exception:
            return None

    async def _seed_position(self) -> Point:
        viewport = self._viewport or _Viewport(1920, 1080)
        margin = viewport.safe_margin
        x = random.uniform(margin, max(margin + 1, viewport.width - margin))
        y = random.uniform(margin, max(margin + 1, viewport.height - margin))
        return x, y

    def _clamp_point(self, point: Point) -> Point:
        viewport = self._viewport or _Viewport(1920, 1080)
        margin = viewport.safe_margin
        
        x, y = point
        min_x, max_x = margin, viewport.width - margin
        min_y, max_y = margin, viewport.height - margin

        # Soft clamp: if out of bounds, clamp but add small noise to avoid perfect straight lines
        if x < min_x:
            x = min_x + random.uniform(0, 1.0)
        elif x > max_x:
            x = max_x - random.uniform(0, 1.0)
            
        if y < min_y:
            y = min_y + random.uniform(0, 1.0)
        elif y > max_y:
            y = max_y - random.uniform(0, 1.0)
            
        return x, y

    def _scale_trajectory(self, old_trajectory: list[Point], new_start: Point, new_end: Point) -> list[Point]:
        if not old_trajectory or len(old_trajectory) < 2:
            return [new_start, new_end]
        old_start = old_trajectory[0]
        old_end = old_trajectory[-1]
        old_dx = old_end[0] - old_start[0]
        old_dy = old_end[1] - old_start[1]
        new_dx = new_end[0] - new_start[0]
        new_dy = new_end[1] - new_start[1]
        old_dist = math.hypot(old_dx, old_dy)
        new_dist = math.hypot(new_dx, new_dy)
        if old_dist == 0:
            return [new_start] * len(old_trajectory)
        scale = new_dist / old_dist
        scaled = []
        for p in old_trajectory:
            rel_x = p[0] - old_start[0]
            rel_y = p[1] - old_start[1]
            new_x = new_start[0] + rel_x * scale
            new_y = new_start[1] + rel_y * scale
            scaled.append((new_x, new_y))
        return scaled

    def _scale_timings(self, old_timings: list[float], new_trajectory: list[Point]) -> list[float]:
        if not old_timings or len(old_timings) != len(new_trajectory):
            # generate default
            return [i * 1000.0 / self.frequency for i in range(len(new_trajectory))]
        # scale by total distance
        old_total_dist = sum(math.hypot(old_trajectory[i+1][0] - old_trajectory[i][0], old_trajectory[i+1][1] - old_trajectory[i][1]) for i in range(len(old_trajectory)-1)) if len(old_trajectory) > 1 else 0
        new_total_dist = sum(math.hypot(new_trajectory[i+1][0] - new_trajectory[i][0], new_trajectory[i+1][1] - new_trajectory[i][1]) for i in range(len(new_trajectory)-1)) if len(new_trajectory) > 1 else 0
        scale = new_total_dist / old_total_dist if old_total_dist != 0 else 1
        return [t * scale for t in old_timings]

    async def _play_trajectory(
        self,
        start: Point,
        end: Point,
        target: Optional[LocatorLike] = None,
        duration: Optional[float] = None,
        min_duration: Optional[float] = None,
    ) -> None:
        if not self._page:
            return
        if start == end:
            return

        # 1. Generate trajectory
        if target and isinstance(target, str) and target in recorded_paths:
            points = recorded_paths[target]
            if points:
                trajectory = [(p[0], p[1]) for p in points]
                timings = [p[2] for p in points]
                trajectory = self._scale_trajectory(trajectory, start, end)
                timings = self._scale_timings(timings, trajectory)
            else:
                trajectory, timings = generate_trajectory(start, end, self.frequency, self.frequency_randomizer)
        else:
            trajectory, timings = generate_trajectory(start, end, self.frequency, self.frequency_randomizer)

        # Apply explicit duration override first, then enforce floor.
        if duration and timings and timings[-1] > 0:
            scale = (duration * 1000.0) / timings[-1]
            timings = [t * scale for t in timings]
        if min_duration and timings and timings[-1] > 0:
            floor_ms = min_duration * 1000.0
            if timings[-1] < floor_ms:
                scale = floor_ms / timings[-1]
                timings = [t * scale for t in timings]

        # NOTE: previous code downsampled to 3-5 waypoints under the assumption
        # that real users emit "bursts of 1-3 samples per movement." Decoded
        # PX12002 capture data proves the opposite: manual sessions emit dense
        # mousemove events at ~7ms intervals (browser-native dispatch rate,
        # 100-140Hz). Bot's sparse 3-5 waypoints with 100-500ms gaps was the
        # distinguishing signature. Keep the full trajectory so PX sees the
        # same smooth high-frequency mousemove cadence as a real user.

        if not trajectory or not timings:
            await self._emit_move(end)
            return

        # -------------------------------------

        loop_start_perf = time.perf_counter()

        points_moved = []

        # Convert ms schedule -> seconds offsets.
        schedule_s = [t / 1000.0 for t in timings]

        # Estimate frame interval to make "late frame" decisions robust even
        # if the generator uses minor timestamp jitter.
        if len(schedule_s) >= 3:
            diffs = [schedule_s[i] - schedule_s[i - 1] for i in range(1, len(schedule_s))]
            frame_interval_s = max(0.001, float(statistics.median(diffs)))
        else:
            frame_interval_s = max(0.001, 1.0 / max(1, int(self.frequency)))

        # If the event loop stalls (OS scheduling jitter / blocking), we avoid
        # emitting a burst of many points back-to-back. Instead we coalesce by
        # skipping to the point whose scheduled time is closest to "now".
        late_threshold_s = frame_interval_s * 2.5
        skipped_frames = 0

        idx = 0
        while idx < len(trajectory):
            # Timing control (reduce visible OS scheduling jitter)
            # - Sleep for most of the remaining time.
            # - Spin/yield in the last ~2ms to avoid oversleeping.
            current_elapsed = time.perf_counter() - loop_start_perf
            target_time_offset = schedule_s[idx]

            # Late-frame coalescing: if we're far behind, skip ahead.
            lag = current_elapsed - target_time_offset
            if lag > late_threshold_s:
                # Find the latest frame that should already have occurred.
                new_idx = idx
                while new_idx + 1 < len(schedule_s) and schedule_s[new_idx + 1] <= current_elapsed:
                    new_idx += 1
                if new_idx != idx:
                    skipped_frames += (new_idx - idx)
                    idx = new_idx
                    target_time_offset = schedule_s[idx]

            # Point selection must happen AFTER coalescing, otherwise we can
            # end up moving a stale point and skipping the true endpoint.
            point = self._clamp_point(trajectory[idx])

            remaining_wait = target_time_offset - current_elapsed

            if remaining_wait > 0.004:
                # leave a small window for coarse timer resolution
                await asyncio.sleep(remaining_wait - 0.002)
            # Fine alignment loop
            while True:
                current_elapsed = time.perf_counter() - loop_start_perf
                remaining_wait = target_time_offset - current_elapsed
                if remaining_wait <= 0:
                    break
                # yield to event loop if we still have meaningful time
                if remaining_wait > 0.001:
                    await asyncio.sleep(0)

            # Log: (x, y, wall_time, intended_elapsed_s, actual_elapsed_s)
            actual_elapsed = time.perf_counter() - loop_start_perf
            points_moved.append((point[0], point[1], time.time(), target_time_offset, actual_elapsed))
            await self._emit_move(point)

            idx += 1

        dist = math.hypot(end[0] - start[0], end[1] - start[1])
        # Expose the last event stream for research/debugging.
        self._debug_last_events = points_moved  # type: ignore[attr-defined]
        if self.task_info:
            self.log.debug(
                f'Moved [{start}] -> [{end}]. Dist: {dist:.1f}px. '
                f'SkippedFrames - {skipped_frames}. Events - {len(points_moved)} - [{self.task_info.email}]'
            )
        else:
            self.log.debug(
                f'Moved [{start}] -> [{end}]. Dist: {dist:.1f}px. '
                f'SkippedFrames - {skipped_frames}. Events - {len(points_moved)}'
            )

    async def _emit_move(self, point: Point) -> None:
        """Move cursor using either Playwright (virtual) or OS (real) backend."""

        if not self._page:
            return

        await self._page.mouse.move(*point)
        if self.mirror_to_os_mouse:
            await self._os_move(point)

    async def _emit_down(self, button: str) -> None:
        if not self._page:
            return
        await self._page.mouse.down(button=button)

    async def _emit_up(self, button: str) -> None:
        if not self._page:
            return
        await self._page.mouse.up(button=button)

    async def _resolve_target(self, target: LocatorLike, timeout: float) \
            -> tuple[Locator, FloatRect] | tuple[ElementHandle, FloatRect]:
        if not self._page:
            raise RuntimeError("HumanMouseController is not bound to a Playwright page")
        locator: Locator | ElementHandle
        if isinstance(target, str):
            locator = self._page.locator(target)
        else:
            locator = target
        if isinstance(locator, Locator):
            await locator.wait_for(state="visible", timeout=timeout)
            await self.scroll_to(locator)
            box = await locator.bounding_box()
            if not box:
                raise RuntimeError("Could not resolve bounding box for locator")
            return locator, box
        if isinstance(locator, ElementHandle):
            # ElementHandles are more prone to being stale/hidden than Locators.
            # Best-effort: wait for visibility and ensure it is in view.
            try:
                await locator.wait_for_element_state("visible")
            except Exception:
                # If the element gets detached/obscured, bounding_box() below
                # will return None and we will raise a clear error.
                pass
            try:
                await self.scroll_to(locator)
            except Exception:
                pass
            box = await locator.bounding_box()
            if not box:
                raise RuntimeError("Could not resolve bounding box for element handle")
            return locator, box
        raise TypeError(f"Unsupported target type: {type(locator)}")

    def _choose_point(self, box: dict) -> Point:
        width = max(box.get("width", 1), 1)
        height = max(box.get("height", 1), 1)
        offset_x = self._offset_within(width)
        offset_y = self._offset_within(height)
        target_x = box["x"] + width / 2 + offset_x
        target_y = box["y"] + height / 2 + offset_y
        min_x = box["x"] + 2
        max_x = box["x"] + width - 2
        min_y = box["y"] + 2
        max_y = box["y"] + height - 2
        target_x = _clamp(target_x, min_x, max_x)
        target_y = _clamp(target_y, min_y, max_y)
        return target_x, target_y

    def _choose_typing_point(self, box: dict) -> Point:
        """Pick a more human point for focusing text inputs.

        Biases toward the left portion of the element, with small vertical
        variation, while staying safely inside the bounding box.
        """
        width = max(box.get("width", 1), 1)
        height = max(box.get("height", 1), 1)

        # Mixture model strongly biased left.
        # Even for text inputs, clicking dead-center repeatedly looks robotic.
        roll = random.random()
        if roll < 0.92:
            # Primary behavior: left-third / near text start.
            rel_x = random.triangular(0.06, 0.45, 0.14)
        else:
            # Rarely: more mid-field clicks, but still not hard-center.
            rel_x = random.triangular(0.18, 0.70, 0.33)

        # Small vertical variance; most people click near the middle height.
        rel_y = random.triangular(0.30, 0.70, 0.50)

        target_x = box["x"] + width * rel_x
        target_y = box["y"] + height * rel_y

        # Keep away from edges/corners to avoid rounded/transparent regions.
        inset = 3
        min_x = box["x"] + inset
        max_x = box["x"] + width - inset
        min_y = box["y"] + inset
        max_y = box["y"] + height - inset
        target_x = _clamp(target_x, min_x, max_x)
        target_y = _clamp(target_y, min_y, max_y)
        return target_x, target_y

    def _offset_within(self, dimension: float) -> float:
        # Old behavior used a mostly-fixed pixel radius, which tends to land
        # close to the center on large elements (looks robotic).
        #
        # New behavior scales randomness with element size while still
        # respecting safe bounds.
        safe_radius = min(
            max(self.offset_radius, dimension * 0.20),
            max(0.0, (dimension / 2.0) - 4.0),
        )
        if safe_radius <= 0:
            return 0.0

        # Mixture model biased *away* from dead-center.
        # Humans seldom hit the exact center repeatedly; they tend to land in a
        # "safe" off-center region. We keep a smaller chance of near-center
        # clicks for realism.
        roll = random.random()
        if roll < 0.72:
            # Off-center magnitude (triangular favors mid/high magnitudes).
            min_mag = safe_radius * 0.18
            mag = random.triangular(min_mag, safe_radius, safe_radius * 0.55)
            offset = mag if random.random() < 0.5 else -mag
        elif roll < 0.92:
            # Occasionally near center.
            offset = random.gauss(0, safe_radius / 4.0)
        else:
            # Rare full-range uniform.
            offset = random.uniform(-safe_radius, safe_radius)
        return _clamp(offset, -safe_radius, safe_radius)


class HumanMouseMixin:
    """Mixin that provides cached controllers per Playwright page."""

    # Project defaults: when using the mixin helpers, we assume you want to
    # drive input via Playwright (`page.mouse`) but still want an emergency ESC
    # abort.
    #
    # Override these attributes on your subclass to change behavior.
    human_mouse_use_os_mouse: bool = False
    human_mouse_mirror_to_os_mouse: bool = False
    human_mouse_abort_on_esc: bool = True
    human_mouse_frequency: int = 10 if is_remote_mode() else DEFAULT_FREQ

    def __init__(self) -> None:
        self._mouse_controllers: dict[int, HumanMouseController] = {}

    async def _mouse(self, page: Page | Frame) -> HumanMouseController:
        key = id(page)
        controller = self._mouse_controllers.get(key)
        if not controller:
            controller = HumanMouseController(
                frequency=getattr(self, 'human_mouse_frequency', DEFAULT_FREQ),
                use_os_mouse=bool(getattr(self, "human_mouse_use_os_mouse", True)),
                mirror_to_os_mouse=bool(getattr(self, "human_mouse_mirror_to_os_mouse", True)),
                abort_on_esc=bool(getattr(self, "human_mouse_abort_on_esc", True)),
                log=getattr(self, 'LOG', None),
            )
            self._mouse_controllers[key] = controller

        # If the consumer (e.g. FifaFlow) has a `task_info`, attach it so the
        # HumanMouseController can include identifying context in logs.
        # (Safe no-op for callers that don't define `task_info`.)
        controller.task_info = getattr(self, "task_info", None)
        await controller.bind_page(page)
        return controller

    async def _mouse_click(self, page: Page, target: LocatorLike, **kwargs) -> Point:
        controller = await self._mouse(page)
        return await controller.click(target, **kwargs)

    async def _mouse_move_to(self, page: Page, target: LocatorLike) -> Point:
        controller = await self._mouse(page)
        return await controller.move_to_target(target)

    async def _mouse_drag(self, page: Page, *args, **kwargs) -> Point:
        controller = await self._mouse(page)
        return await controller.drag(*args, **kwargs)

    async def _mouse_type(self, page: Page | Frame, target: LocatorLike, text: str, timeout: float, **kwargs) -> None:
        controller = await self._mouse(page)
        await controller.focus_and_type(target, text, timeout=timeout, **kwargs)

    async def _mouse_scroll_to(self, page: Page, target: LocatorLike) -> bool:
        controller = await self._mouse(page)
        return await controller.scroll_to(target)

    def _release_mouse(self, page: Page) -> None:
        controller = self._mouse_controllers.pop(id(page), None)
        if controller:
            controller.close()
 
    def _release_all_mice(self) -> None:
        for controller in self._mouse_controllers.values():
            controller.close()
        self._mouse_controllers.clear()


_MM_VISUALIZER_JS = r'''
() => {
  const ensureHelperOnTop = (el) => {
    if (!el) return;
    const s = el.style;
    s.setProperty('width', '18px', 'important');
    s.setProperty('height', '18px', 'important');
    s.background = s.background || 'rgba(255, 0, 0, 0.8)';
    s.setProperty('background', s.background, 'important');
    s.setProperty('position', 'absolute', 'important');
    s.setProperty('border-radius', '50%', 'important');
    s.setProperty('z-index', '2147483647', 'important');
    s.setProperty('pointer-events', 'none', 'important');
    s.setProperty('box-shadow', '0 0 0 2px rgba(0,0,0,0.35)', 'important');
    s.setProperty('transition', 'background 0.15s, transform 0.15s', 'important');
  };

  const existing = document.getElementById('mouse-helper');
  if (existing) { ensureHelperOnTop(existing); return true; }
  if (window.__mmColoringInstalled) return true;

  const install = () => {
    if (window.__mmColoringInstalled) return;
    window.__mmColoringInstalled = true;
    const parent = document.body || document.documentElement;
    if (!parent) return;

    const box = document.createElement('div');
    box.id = 'mouse-helper';
    ensureHelperOnTop(box);
    parent.appendChild(box);

    document.addEventListener('mousemove', (ev) => {
      box.style.left = (ev.pageX - 9) + 'px';
      box.style.top  = (ev.pageY - 9) + 'px';
      const trail = box.cloneNode();
      trail.id = '';
      ensureHelperOnTop(trail);
      trail.style.setProperty('width',  '12px', 'important');
      trail.style.setProperty('height', '12px', 'important');
      trail.style.left = (ev.pageX - 6) + 'px';
      trail.style.top  = (ev.pageY - 6) + 'px';
      trail.style.setProperty('background', 'rgba(0,255,0,0.35)', 'important');
      trail.style.setProperty('box-shadow', 'none', 'important');
      parent.appendChild(trail);
      setTimeout(() => trail.remove(), 3000);
    }, { capture: true, passive: true });

    document.addEventListener('pointermove', (ev) => {
      box.style.left = (ev.pageX - 9) + 'px';
      box.style.top  = (ev.pageY - 9) + 'px';
    }, { capture: true, passive: true });

    document.addEventListener('click', (ev) => {
      box.style.setProperty('background', 'rgba(0,160,255,0.95)', 'important');
      box.style.setProperty('transform', 'scale(1.25)', 'important');
      const ripple = document.createElement('div');
      ensureHelperOnTop(ripple);
      ripple.style.setProperty('width',  '44px', 'important');
      ripple.style.setProperty('height', '44px', 'important');
      ripple.style.left = (ev.pageX - 22) + 'px';
      ripple.style.top  = (ev.pageY - 22) + 'px';
      ripple.style.setProperty('background', 'rgba(0,160,255,0.20)', 'important');
      ripple.style.setProperty('box-shadow', '0 0 0 3px rgba(0,160,255,0.95)', 'important');
      ripple.style.setProperty('transition', 'opacity 0.35s, transform 0.35s', 'important');
      ripple.style.setProperty('transform', 'scale(0.75)', 'important');
      parent.appendChild(ripple);
      requestAnimationFrame(() => { ripple.style.opacity = '0'; ripple.style.transform = 'scale(1.35)'; });
      setTimeout(() => ripple.remove(), 500);
      setTimeout(() => {
        box.style.setProperty('background', 'rgba(255,0,0,0.8)', 'important');
        box.style.setProperty('transform', 'scale(1)', 'important');
      }, 250);
    }, { capture: true, passive: true });
  };

  if (document.readyState === 'loading') {
    window.addEventListener('DOMContentLoaded', install, { once: true });
  } else {
    install();
  }
  return true;
}
'''


async def install_mouse_visualizer(page: Page) -> None:
    """Inject a visual cursor overlay into the page (and all its frames).

    Draws a red dot that follows page.mouse movements, leaves a green trail,
    and flashes blue on clicks. Useful for visually confirming where the bot
    is clicking during headed runs. No-ops if already installed.
    """
    try:
        await page.evaluate(_MM_VISUALIZER_JS)
    except Exception as exc:
        LOG.debug(f'install_mouse_visualizer main frame failed: {exc!r}')
    for frame in page.frames:
        if frame is page.main_frame:
            continue
        try:
            await frame.evaluate(_MM_VISUALIZER_JS)
        except Exception:
            pass
