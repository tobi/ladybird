/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/Function.h>
#include <AK/Optional.h>
#include <AK/OwnPtr.h>
#include <AK/Types.h>
#include <AK/Vector.h>
#include <AK/kmalloc.h>

#include <QImage>
#include <QObject>
#include <QPoint>
#include <QPointer>
#include <QTimer>
#include <QVariantAnimation>

class QWidget;

namespace Ladybird {

class FloatingSurfaceLayer;
class WebContentView;

// Tracks a two-finger touchpad scroll gesture on platforms without AppKit's native swipe tracker.
// While waiting for the page to confirm that no scroller can take the first horizontal step
// (EventResult::NothingToScroll), incoming horizontal deltas are buffered so that swipe progress
// starts immediately without latency once the UI claims the gesture.
class SwipeNavigationTracker {
public:
    AK_ALLOC_WITH_KMALLOC;

    // Horizontal travel in logical CSS pixels required to activate back/forward navigation.
    static constexpr double swipe_distance_to_navigate = 320.0;

    enum class WheelActionKind : u8 {
        ForwardToPage,
        UpdateSwipe,
        FinishSwipe,
        ConsumeSilently,
    };

    struct WheelAction {
        WheelActionKind kind { WheelActionKind::ForwardToPage };
        // Non-zero when kind == ForwardToPage and this event belongs to an ongoing touchpad gesture.
        u64 gesture_id { 0 };
        // Set when a previously tracked swipe was interrupted by a new gesture without a ScrollEnd.
        Optional<bool> cancelled_previous_swipes_back {};
        bool swipes_back { false };
        qreal progress { 0 };
        bool navigates { false };
    };

    struct SwipeStart {
        bool swipes_back { false };
        qreal progress { 0 };
    };

    WheelAction handle_wheel_event(Qt::ScrollPhase phase, double delta_x);
    Optional<SwipeStart> begin_swipe(u64 gesture_id, double trigger_delta_x, bool can_navigate_back, bool can_navigate_forward);
    Optional<bool> cancel();

    bool is_tracking() const { return m_state == State::Tracking; }

private:
    enum class State : u8 {
        Idle,
        Pending,
        Tracking,
        Ignored,
    };

    void start_pending_gesture(double delta_x);
    void advance_progress(double delta_x);

    State m_state { State::Idle };
    u64 m_current_gesture_id { 0 };
    bool m_swipes_back { false };
    qreal m_progress { 0 };
    bool m_absorb_momentum_after_swipe { false };
    Vector<double, 16> m_pending_deltas;
};

// Draws and animates the circular chevron swipe indicator over the page on non-macOS platforms.
class SwipeIndicator final : public QObject {
public:
    AK_ALLOC_WITH_KMALLOC;

    static constexpr qreal DIAMETER = 40;
    static constexpr qreal TRAVEL = 16;
    static constexpr int SHADOW_PADDING = 12;
    static constexpr int IMAGE_SIZE = static_cast<int>(DIAMETER) + 2 * SHADOW_PADDING;

    struct HostCallbacks {
        Function<bool(QImage const&, QPoint)> show_over_page;
        Function<void()> hide_over_page;
        Function<WebContentView*()> shown_view;
    };

    SwipeIndicator(QWidget& page_area, HostCallbacks);
    virtual ~SwipeIndicator() override;

    void show(bool swipes_back, qreal progress);
    void confirm();
    void hide(bool swipes_back);
    void hide_at_once();

    bool is_visible() const { return m_visible; }
    qreal progress() const { return m_progress; }
    bool is_activated() const { return m_activated; }
    QImage render_image(qreal device_pixel_ratio) const;
    QPoint image_position() const;

private:
    class OverlayWidget;

    void stop_animations();
    void present();
    void hide_presented();
    void detach_floating_surface();

    QPointer<QWidget> m_page_area;
    HostCallbacks m_callbacks;

    bool m_visible { false };
    bool m_swipes_back { true };
    qreal m_progress { 0 };
    qreal m_opacity { 0 };
    qreal m_activation_blend { 0 };
    bool m_activated { false };
    bool m_using_page_overlay { false };

    QVariantAnimation m_activation_animation;
    QTimer m_confirm_hold_timer;
    QVariantAnimation m_dismiss_animation;

    QPointer<OverlayWidget> m_overlay_widget;
    QPointer<WebContentView> m_floating_surface_view;
#ifdef USE_DIRECTX
    OwnPtr<FloatingSurfaceLayer> m_floating_surface_layer;
#endif
};

}
