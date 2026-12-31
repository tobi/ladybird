/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Math.h>
#include <UI/Qt/Motion.h>
#include <UI/Qt/SwipeNavigation.h>
#include <UI/Qt/SystemAppearance.h>
#include <UI/Qt/Theme.h>
#include <UI/Qt/WebContentView.h>
#ifdef USE_DIRECTX
#    include <UI/Qt/FloatingSurfaceLayer.h>
#endif

#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPen>
#include <QRadialGradient>
#include <QWidget>

namespace Ladybird {

void SwipeNavigationTracker::start_pending_gesture(double delta_x)
{
    ++m_current_gesture_id;
    m_state = State::Pending;
    m_progress = 0;
    m_pending_deltas.clear();
    if (delta_x != 0)
        m_pending_deltas.append(delta_x);
}

void SwipeNavigationTracker::advance_progress(double delta_x)
{
    // The indicator follows how far the fingers moved either way since it last stopped at either end, so it starts
    // going back out as soon as the fingers turn around.
    double signed_delta = m_swipes_back ? -delta_x : delta_x;
    m_progress = clamp(m_progress + signed_delta / swipe_distance_to_navigate, 0.0, 1.0);
}

SwipeNavigationTracker::WheelAction SwipeNavigationTracker::handle_wheel_event(Qt::ScrollPhase phase, double delta_x)
{
    if (phase == Qt::ScrollMomentum && m_absorb_momentum_after_swipe && m_state == State::Idle)
        return { .kind = WheelActionKind::ConsumeSilently };
    if (phase != Qt::ScrollMomentum)
        m_absorb_momentum_after_swipe = false;

    switch (m_state) {
    case State::Idle:
        if (phase == Qt::ScrollBegin || phase == Qt::ScrollUpdate) {
            start_pending_gesture(delta_x);
            return { .kind = WheelActionKind::ForwardToPage, .gesture_id = m_current_gesture_id };
        }
        return { .kind = WheelActionKind::ForwardToPage };

    case State::Pending:
        switch (phase) {
        case Qt::ScrollBegin:
            start_pending_gesture(delta_x);
            return { .kind = WheelActionKind::ForwardToPage, .gesture_id = m_current_gesture_id };
        case Qt::ScrollUpdate:
            if (delta_x != 0 && m_pending_deltas.size() < 64)
                m_pending_deltas.append(delta_x);
            return { .kind = WheelActionKind::ForwardToPage, .gesture_id = m_current_gesture_id };
        case Qt::ScrollEnd:
        case Qt::ScrollMomentum:
        case Qt::NoScrollPhase:
            m_state = State::Idle;
            m_pending_deltas.clear();
            return { .kind = WheelActionKind::ForwardToPage };
        }
        VERIFY_NOT_REACHED();

    case State::Ignored:
        switch (phase) {
        case Qt::ScrollBegin:
            start_pending_gesture(delta_x);
            return { .kind = WheelActionKind::ForwardToPage, .gesture_id = m_current_gesture_id };
        case Qt::ScrollUpdate:
            return { .kind = WheelActionKind::ForwardToPage };
        case Qt::ScrollEnd:
        case Qt::ScrollMomentum:
        case Qt::NoScrollPhase:
            m_state = State::Idle;
            return { .kind = WheelActionKind::ForwardToPage };
        }
        VERIFY_NOT_REACHED();

    case State::Tracking:
        switch (phase) {
        case Qt::ScrollUpdate:
            advance_progress(delta_x);
            return {
                .kind = WheelActionKind::UpdateSwipe,
                .swipes_back = m_swipes_back,
                .progress = m_progress,
            };
        case Qt::ScrollEnd:
        case Qt::ScrollMomentum: {
            if (phase == Qt::ScrollEnd)
                advance_progress(delta_x);
            bool swipes_back = m_swipes_back;
            qreal progress = m_progress;
            bool navigates = progress >= 1.0;
            m_state = State::Idle;
            m_progress = 0;
            m_absorb_momentum_after_swipe = true;
            return {
                .kind = WheelActionKind::FinishSwipe,
                .swipes_back = swipes_back,
                .progress = progress,
                .navigates = navigates,
            };
        }
        case Qt::ScrollBegin: {
            bool previous_swipes_back = m_swipes_back;
            start_pending_gesture(delta_x);
            return {
                .kind = WheelActionKind::ForwardToPage,
                .gesture_id = m_current_gesture_id,
                .cancelled_previous_swipes_back = previous_swipes_back,
            };
        }
        case Qt::NoScrollPhase: {
            bool previous_swipes_back = m_swipes_back;
            m_state = State::Idle;
            m_progress = 0;
            return {
                .kind = WheelActionKind::ForwardToPage,
                .cancelled_previous_swipes_back = previous_swipes_back,
            };
        }
        }
        VERIFY_NOT_REACHED();
    }
    VERIFY_NOT_REACHED();
}

Optional<SwipeNavigationTracker::SwipeStart> SwipeNavigationTracker::begin_swipe(u64 gesture_id, double trigger_delta_x, bool can_navigate_back, bool can_navigate_forward)
{
    if (m_state != State::Pending || gesture_id == 0 || gesture_id != m_current_gesture_id || trigger_delta_x == 0)
        return {};

    // The step the page answered for says which way the swipe goes, as the fingers may have turned around since.
    bool swipes_back = trigger_delta_x < 0;
    if (swipes_back ? !can_navigate_back : !can_navigate_forward) {
        m_state = State::Ignored;
        m_pending_deltas.clear();
        return {};
    }

    m_state = State::Tracking;
    m_swipes_back = swipes_back;
    m_progress = 0;
    if (m_pending_deltas.is_empty()) {
        advance_progress(trigger_delta_x);
    } else {
        for (auto delta_x : m_pending_deltas)
            advance_progress(delta_x);
    }
    m_pending_deltas.clear();
    return SwipeStart {
        .swipes_back = m_swipes_back,
        .progress = m_progress,
    };
}

Optional<bool> SwipeNavigationTracker::cancel()
{
    m_absorb_momentum_after_swipe = false;
    m_pending_deltas.clear();
    if (m_state != State::Tracking) {
        m_state = State::Idle;
        m_progress = 0;
        return {};
    }
    bool swipes_back = m_swipes_back;
    m_state = State::Idle;
    m_progress = 0;
    return swipes_back;
}

class SwipeIndicator::OverlayWidget final : public QWidget {
public:
    AK_ALLOC_WITH_KMALLOC;

    explicit OverlayWidget(QWidget* parent)
        : QWidget(parent)
    {
        setAttribute(Qt::WA_TransparentForMouseEvents);
        setAttribute(Qt::WA_TranslucentBackground);
        setFocusPolicy(Qt::NoFocus);
        setFixedSize(IMAGE_SIZE, IMAGE_SIZE);
    }

    void set_image(QImage image)
    {
        m_image = AK::move(image);
        update();
    }

protected:
    virtual void paintEvent(QPaintEvent*) override
    {
        if (m_image.isNull())
            return;
        QPainter painter(this);
        painter.drawImage(QPointF(0, 0), m_image);
    }

private:
    QImage m_image;
};

static QColor blend_colors(QColor const& from, QColor const& to, qreal t)
{
    return QColor::fromRgbF(
        static_cast<float>(from.redF() + (to.redF() - from.redF()) * t),
        static_cast<float>(from.greenF() + (to.greenF() - from.greenF()) * t),
        static_cast<float>(from.blueF() + (to.blueF() - from.blueF()) * t),
        static_cast<float>(from.alphaF() + (to.alphaF() - from.alphaF()) * t));
}

SwipeIndicator::SwipeIndicator(QWidget& page_area, HostCallbacks callbacks)
    : m_page_area(&page_area)
    , m_callbacks(AK::move(callbacks))
{
    m_activation_animation.setDuration(Motion::FAST);
    m_activation_animation.setEasingCurve(QEasingCurve::OutCubic);
    QObject::connect(&m_activation_animation, &QVariantAnimation::valueChanged, this, [this](QVariant const& value) {
        m_activation_blend = value.toReal();
        if (m_visible)
            present();
    });

    m_confirm_hold_timer.setSingleShot(true);
    m_confirm_hold_timer.setInterval(Motion::FAST);
    QObject::connect(&m_confirm_hold_timer, &QTimer::timeout, this, [this] {
        if (!m_visible)
            return;
        qreal start_opacity = m_opacity;
        m_dismiss_animation.stop();
        m_dismiss_animation.disconnect(this);
        m_dismiss_animation.setDuration(Motion::BASE);
        m_dismiss_animation.setEasingCurve(QEasingCurve::OutCubic);
        m_dismiss_animation.setStartValue(start_opacity);
        m_dismiss_animation.setEndValue(0.0);
        QObject::connect(&m_dismiss_animation, &QVariantAnimation::valueChanged, this, [this](QVariant const& value) {
            m_opacity = value.toReal();
            if (m_visible)
                present();
        });
        QObject::connect(&m_dismiss_animation, &QVariantAnimation::finished, this, [this] {
            hide_at_once();
        });
        m_dismiss_animation.start();
    });
}

SwipeIndicator::~SwipeIndicator()
{
    hide_at_once();
    delete m_overlay_widget.data();
}

void SwipeIndicator::stop_animations()
{
    m_confirm_hold_timer.stop();
    m_dismiss_animation.stop();
    m_dismiss_animation.disconnect(this);
    m_activation_animation.stop();
}

void SwipeIndicator::show(bool swipes_back, qreal progress)
{
    if (!m_page_area)
        return;

    progress = clamp(progress, 0.0, 1.0);
    bool starts_swipe = !m_visible || m_confirm_hold_timer.isActive() || m_dismiss_animation.state() == QAbstractAnimation::Running;
    if (starts_swipe) {
        stop_animations();
        m_swipes_back = swipes_back;
    }

    bool activated = progress >= 1.0;
    if (starts_swipe) {
        m_activated = activated;
        m_activation_blend = activated ? 1.0 : 0.0;
    } else if (activated != m_activated) {
        m_activated = activated;
        m_activation_animation.stop();
        m_activation_animation.setStartValue(m_activation_blend);
        m_activation_animation.setEndValue(activated ? 1.0 : 0.0);
        m_activation_animation.start();
    }

    m_visible = true;
    m_progress = progress;
    m_opacity = progress;
    present();
}

void SwipeIndicator::confirm()
{
    if (!m_visible)
        return;
    m_dismiss_animation.stop();
    m_dismiss_animation.disconnect(this);
    m_confirm_hold_timer.start();
}

void SwipeIndicator::hide(bool swipes_back)
{
    if (!m_visible)
        return;
    m_swipes_back = swipes_back;
    m_confirm_hold_timer.stop();
    m_dismiss_animation.stop();
    m_dismiss_animation.disconnect(this);

    qreal start_progress = m_progress;
    qreal start_opacity = m_opacity;
    if (start_opacity <= 0.0) {
        hide_at_once();
        return;
    }

    m_dismiss_animation.setDuration(Motion::BASE);
    m_dismiss_animation.setEasingCurve(QEasingCurve::OutCubic);
    m_dismiss_animation.setStartValue(1.0);
    m_dismiss_animation.setEndValue(0.0);
    QObject::connect(&m_dismiss_animation, &QVariantAnimation::valueChanged, this, [this, start_progress, start_opacity](QVariant const& value) {
        qreal t = value.toReal();
        m_progress = start_progress * t;
        m_opacity = start_opacity * t;
        if (m_visible)
            present();
    });
    QObject::connect(&m_dismiss_animation, &QVariantAnimation::finished, this, [this] {
        hide_at_once();
    });
    m_dismiss_animation.start();
}

void SwipeIndicator::hide_at_once()
{
    stop_animations();
    m_visible = false;
    m_progress = 0;
    m_opacity = 0;
    m_activated = false;
    m_activation_blend = 0;
    hide_presented();
}

QPoint SwipeIndicator::image_position() const
{
    if (!m_page_area)
        return {};
    qreal effective_progress = SystemAppearance::prefers_reduced_motion() ? 1.0 : m_progress;
    qreal distance_from_edge = DIAMETER / 2.0 + TRAVEL * effective_progress;
    qreal center_x = m_swipes_back ? distance_from_edge : m_page_area->width() - distance_from_edge;
    qreal center_y = m_page_area->height() / 2.0;
    return {
        qRound(center_x - IMAGE_SIZE / 2.0),
        qRound(center_y - IMAGE_SIZE / 2.0),
    };
}

QImage SwipeIndicator::render_image(qreal device_pixel_ratio) const
{
    if (!m_page_area)
        return {};

    // The chevron is the back and forward icon of the chrome, 5 by 10 px on its 16 px grid. It is centered on its ink
    // rather than its bounds, as Material's chevrons are: its arms spread toward its open side and overlap at its tip,
    // which puts the middle of its ink 0.2 px of the grid toward the open side, so it moves that far toward its tip.
    static constexpr qreal icon_scale = 1.5;
    static constexpr qreal chevron_half_width = 2.5 * icon_scale;
    static constexpr qreal chevron_half_height = 5.0 * icon_scale;
    static constexpr qreal chevron_optical_shift = 0.2 * icon_scale;

    int pixel_size = qRound(IMAGE_SIZE * device_pixel_ratio);
    QImage image { pixel_size, pixel_size, QImage::Format_ARGB32_Premultiplied };
    image.setDevicePixelRatio(device_pixel_ratio);
    image.fill(Qt::transparent);

    if (m_opacity <= 0.0)
        return image;

    auto palette = Theme::chrome_palette(*m_page_area);
    auto normal_fill = palette.color(QPalette::Window);
    auto normal_stroke = palette.color(QPalette::WindowText);
    auto fill = blend_colors(normal_fill, normal_stroke, m_activation_blend);
    auto stroke = blend_colors(normal_stroke, normal_fill, m_activation_blend);

    QPainter painter { &image };
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setOpacity(clamp(m_opacity, 0.0, 1.0));

    qreal center = IMAGE_SIZE / 2.0;
    qreal radius = DIAMETER / 2.0;

    // Soft circular drop shadow matching shadowOpacity=0.25, shadowRadius=6.
    qreal shadow_outer_radius = radius + 10.0;
    QRadialGradient shadow { QPointF { center, center }, shadow_outer_radius };
    shadow.setColorAt(0.0, QColor(0, 0, 0, 64));
    shadow.setColorAt((radius - 1.0) / shadow_outer_radius, QColor(0, 0, 0, 60));
    shadow.setColorAt((radius + 2.0) / shadow_outer_radius, QColor(0, 0, 0, 32));
    shadow.setColorAt((radius + 5.5) / shadow_outer_radius, QColor(0, 0, 0, 10));
    shadow.setColorAt(1.0, QColor(0, 0, 0, 0));
    painter.setPen(Qt::NoPen);
    painter.setBrush(shadow);
    painter.drawEllipse(QPointF { center, center }, shadow_outer_radius, shadow_outer_radius);

    painter.setBrush(fill);
    painter.drawEllipse(QPointF { center, center }, radius, radius);

    qreal toward_tail = m_swipes_back ? 1.0 : -1.0;
    qreal chevron_center_x = center - toward_tail * chevron_optical_shift;
    qreal tail_x = chevron_center_x + toward_tail * chevron_half_width;
    qreal tip_x = chevron_center_x - toward_tail * chevron_half_width;

    QPainterPath chevron;
    chevron.moveTo(tail_x, center - chevron_half_height);
    chevron.lineTo(tip_x, center);
    chevron.lineTo(tail_x, center + chevron_half_height);

    QPen pen { stroke, 1.5 * icon_scale, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin };
    painter.setPen(pen);
    painter.setBrush(Qt::NoBrush);
    painter.drawPath(chevron);

    return image;
}

void SwipeIndicator::present()
{
    if (!m_page_area || !m_visible)
        return;

    auto dpr = m_page_area->devicePixelRatioF();
    auto image = render_image(dpr);
    auto position = image_position();

    if (m_callbacks.show_over_page && m_callbacks.show_over_page(image, position)) {
        m_using_page_overlay = true;
        if (m_overlay_widget) {
            m_overlay_widget->hide();
            detach_floating_surface();
        }
        return;
    }

    if (m_using_page_overlay) {
        if (m_callbacks.hide_over_page)
            m_callbacks.hide_over_page();
        m_using_page_overlay = false;
    }

    if (!m_overlay_widget) {
        m_overlay_widget = new OverlayWidget(m_page_area);
#ifdef USE_DIRECTX
        if (FloatingSurfaceLayer::are_available())
            m_floating_surface_layer = make<FloatingSurfaceLayer>(*m_overlay_widget, nullptr, 0);
#endif
    }

#if defined(USE_VULKAN_DMABUF_IMAGES) && !defined(AK_OS_MACOS) && !defined(USE_DIRECTX)
    if (auto* view = m_callbacks.shown_view ? m_callbacks.shown_view() : nullptr; view && m_floating_surface_view != view) {
        detach_floating_surface();
        m_floating_surface_view = view;
        view->add_floating_surface(*m_overlay_widget, WebContentView::FloatingSurfaceStay::Briefly);
    }
#endif

    m_overlay_widget->set_image(AK::move(image));
    m_overlay_widget->move(position);
    m_overlay_widget->raise();
    m_overlay_widget->show();
}

void SwipeIndicator::hide_presented()
{
    if (m_using_page_overlay) {
        if (m_callbacks.hide_over_page)
            m_callbacks.hide_over_page();
        m_using_page_overlay = false;
    }
    if (m_overlay_widget)
        m_overlay_widget->hide();
    detach_floating_surface();
}

void SwipeIndicator::detach_floating_surface()
{
    if (m_floating_surface_view && m_overlay_widget)
        m_floating_surface_view->remove_floating_surface(*m_overlay_widget);
    m_floating_surface_view = nullptr;
}

}
