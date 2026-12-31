/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibTest/TestCase.h>
#include <UI/Qt/SwipeNavigation.h>

#include <QWidget>

using Ladybird::SwipeIndicator;
using Ladybird::SwipeNavigationTracker;

TEST_CASE(swipe_back_and_forward_when_past_threshold)
{
    SwipeNavigationTracker tracker;

    constexpr auto threshold = SwipeNavigationTracker::swipe_distance_to_navigate;

    // Swiping back (delta_x < 0): ScrollBegin -> NothingToScroll -> ScrollUpdate past threshold -> ScrollEnd.
    auto begin = tracker.handle_wheel_event(Qt::ScrollBegin, -40);
    EXPECT_EQ(begin.kind, SwipeNavigationTracker::WheelActionKind::ForwardToPage);
    EXPECT(begin.gesture_id != 0);

    auto started = tracker.begin_swipe(begin.gesture_id, -40, true, false);
    EXPECT(started.has_value());
    EXPECT(started->swipes_back);
    EXPECT_APPROXIMATE(started->progress, 40.0 / threshold);

    auto update = tracker.handle_wheel_event(Qt::ScrollUpdate, -(threshold - 40));
    EXPECT_EQ(update.kind, SwipeNavigationTracker::WheelActionKind::UpdateSwipe);
    EXPECT(update.swipes_back);
    EXPECT_EQ(update.progress, 1.0);

    auto finish = tracker.handle_wheel_event(Qt::ScrollEnd, 0);
    EXPECT_EQ(finish.kind, SwipeNavigationTracker::WheelActionKind::FinishSwipe);
    EXPECT(finish.swipes_back);
    EXPECT(finish.navigates);
    EXPECT(!tracker.is_tracking());

    // Swiping forward (delta_x > 0).
    auto fwd_begin = tracker.handle_wheel_event(Qt::ScrollBegin, 30);
    EXPECT(fwd_begin.gesture_id != begin.gesture_id);
    auto fwd_started = tracker.begin_swipe(fwd_begin.gesture_id, 30, false, true);
    EXPECT(fwd_started.has_value());
    EXPECT(!fwd_started->swipes_back);

    auto fwd_update = tracker.handle_wheel_event(Qt::ScrollUpdate, threshold - 30);
    EXPECT_EQ(fwd_update.kind, SwipeNavigationTracker::WheelActionKind::UpdateSwipe);
    EXPECT(!fwd_update.swipes_back);
    EXPECT_EQ(fwd_update.progress, 1.0);

    auto fwd_finish = tracker.handle_wheel_event(Qt::ScrollEnd, 0);
    EXPECT_EQ(fwd_finish.kind, SwipeNavigationTracker::WheelActionKind::FinishSwipe);
    EXPECT(!fwd_finish.swipes_back);
    EXPECT(fwd_finish.navigates);
}

TEST_CASE(short_swipe_and_reversed_swipe_do_not_navigate)
{
    SwipeNavigationTracker tracker;

    // Short swipe under threshold.
    auto begin = tracker.handle_wheel_event(Qt::ScrollBegin, -30);
    auto started = tracker.begin_swipe(begin.gesture_id, -30, true, true);
    EXPECT(started.has_value());

    auto update = tracker.handle_wheel_event(Qt::ScrollUpdate, -50);
    EXPECT_EQ(update.kind, SwipeNavigationTracker::WheelActionKind::UpdateSwipe);
    EXPECT(update.progress < 1.0);

    auto finish = tracker.handle_wheel_event(Qt::ScrollEnd, 0);
    EXPECT_EQ(finish.kind, SwipeNavigationTracker::WheelActionKind::FinishSwipe);
    EXPECT(!finish.navigates);

    // Swipe past threshold, overshoot, then reverse slightly: immediately drops below 1.0 and cancels.
    auto rev_begin = tracker.handle_wheel_event(Qt::ScrollBegin, -80);
    auto rev_started = tracker.begin_swipe(rev_begin.gesture_id, -80, true, true);
    EXPECT(rev_started.has_value());

    auto overshoot = tracker.handle_wheel_event(Qt::ScrollUpdate, -SwipeNavigationTracker::swipe_distance_to_navigate);
    EXPECT_EQ(overshoot.progress, 1.0);

    auto turned_back = tracker.handle_wheel_event(Qt::ScrollUpdate, 20);
    EXPECT(turned_back.progress < 1.0);

    auto rev_finish = tracker.handle_wheel_event(Qt::ScrollEnd, 0);
    EXPECT_EQ(rev_finish.kind, SwipeNavigationTracker::WheelActionKind::FinishSwipe);
    EXPECT(!rev_finish.navigates);
}

TEST_CASE(swipe_buffers_in_flight_deltas_and_ignores_stale_or_impossible_gestures)
{
    SwipeNavigationTracker tracker;

    // Pending deltas arriving before NothingToScroll are folded into initial progress.
    auto begin = tracker.handle_wheel_event(Qt::ScrollBegin, -20);
    auto in_flight = tracker.handle_wheel_event(Qt::ScrollUpdate, -60);
    EXPECT_EQ(in_flight.kind, SwipeNavigationTracker::WheelActionKind::ForwardToPage);
    EXPECT_EQ(in_flight.gesture_id, begin.gesture_id);

    auto started = tracker.begin_swipe(begin.gesture_id, -20, true, false);
    EXPECT(started.has_value());
    EXPECT_APPROXIMATE(started->progress, 80.0 / SwipeNavigationTracker::swipe_distance_to_navigate);

    // Cancelling ends tracking and reports the direction so the indicator can be hidden.
    auto cancelled = tracker.cancel();
    EXPECT(cancelled.has_value());
    EXPECT(*cancelled);
    EXPECT(!tracker.is_tracking());

    // A stale gesture ID after the gesture ended is ignored.
    auto next = tracker.handle_wheel_event(Qt::ScrollBegin, -20);
    (void)tracker.handle_wheel_event(Qt::ScrollEnd, 0);
    EXPECT(!tracker.begin_swipe(next.gesture_id, -20, true, true).has_value());

    // Swiping in a direction with no history leaves the gesture to the page.
    auto blocked = tracker.handle_wheel_event(Qt::ScrollBegin, -20);
    EXPECT(!tracker.begin_swipe(blocked.gesture_id, -20, false, true).has_value());
    auto still_forwarded = tracker.handle_wheel_event(Qt::ScrollUpdate, -100);
    EXPECT_EQ(still_forwarded.kind, SwipeNavigationTracker::WheelActionKind::ForwardToPage);
    EXPECT_EQ(still_forwarded.gesture_id, 0u);
    (void)tracker.handle_wheel_event(Qt::ScrollEnd, 0);
}

TEST_CASE(swipe_handles_zero_delta_begin_and_trailing_delta_on_end)
{
    SwipeNavigationTracker tracker;

    auto begin = tracker.handle_wheel_event(Qt::ScrollBegin, 0);
    EXPECT(begin.gesture_id != 0);
    auto first_move = tracker.handle_wheel_event(Qt::ScrollUpdate, -40);
    EXPECT_EQ(first_move.gesture_id, begin.gesture_id);

    auto started = tracker.begin_swipe(first_move.gesture_id, -40, true, false);
    EXPECT(started.has_value());

    // Compositor delivers final axis delta in the same frame as axis_stop (ScrollEnd).
    auto finish = tracker.handle_wheel_event(Qt::ScrollEnd, -(SwipeNavigationTracker::swipe_distance_to_navigate - 40));
    EXPECT_EQ(finish.kind, SwipeNavigationTracker::WheelActionKind::FinishSwipe);
    EXPECT(finish.navigates);
}

TEST_CASE(swipe_indicator_renders_and_positions_from_edge)
{
    QWidget page_area;
    page_area.resize(800, 600);

    bool overlay_shown = false;
    bool overlay_hidden = false;
    QPoint last_position;
    QImage last_image;

    SwipeIndicator indicator {
        page_area,
        {
            .show_over_page = [&](QImage const& image, QPoint position) {
                overlay_shown = true;
                last_image = image;
                last_position = position;
                return true; },
            .hide_over_page = [&] { overlay_hidden = true; },
            .shown_view = []() -> Ladybird::WebContentView* { return nullptr; },
        },
    };

    indicator.show(true, 0.5);
    EXPECT(indicator.is_visible());
    EXPECT(!indicator.is_activated());
    EXPECT(overlay_shown);
    EXPECT(!last_image.isNull());
    // Left-edge back indicator sits near x = 0, centered vertically.
    EXPECT(last_position.x() < page_area.width() / 4);
    EXPECT(last_position.y() > page_area.height() / 4);

    auto half_x = last_position.x();
    indicator.show(true, 1.0);
    EXPECT(indicator.is_activated());
    EXPECT(last_position.x() >= half_x);

    indicator.hide_at_once();
    EXPECT(!indicator.is_visible());
    EXPECT(overlay_hidden);

    // Right-edge forward indicator sits near the right edge.
    indicator.show(false, 1.0);
    EXPECT(indicator.is_visible());
    EXPECT(indicator.is_activated());
    EXPECT(last_position.x() > page_area.width() * 3 / 4);
    indicator.hide_at_once();
}
