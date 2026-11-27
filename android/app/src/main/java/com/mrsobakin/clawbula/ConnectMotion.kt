package com.mrsobakin.clawbula

import android.view.HapticFeedbackConstants
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.State
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.MotionDurationScale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.geometry.isSpecified
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.unit.DpOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.util.lerp
import kotlinx.coroutines.delay
import kotlin.coroutines.coroutineContext
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.random.Random

val ConnectButtonSize = 148.dp

val ConnectStageSize = 184.dp

/** Button diameter in the 108-unit icon coordinate space. */
private const val ICON_SPAN = 88f

/** Fingertip contact point relative to the button center. */
val PinchOffset = DpOffset(ConnectButtonSize * (ClawShape.Pinch.x / ICON_SPAN), ConnectButtonSize * (ClawShape.Pinch.y / ICON_SPAN))

/** Max claw opening angle (degrees) and hold duration to reach it. */
private const val WIDE_DEGREES = 32f
private const val HOLD_SECONDS = 1.1f

/**
 * Target closing angle (degrees) when squeezing an active node's claw.
 * With spring overshoot (~1.23x), peaks near 2.8 degrees, just shy of touching.
 */
private const val SQUEEZE_DEGREES = 2.25f

private const val SQUEEZE_SECONDS = 0.6f

/** Underdamped spring from 0 to 1: first crosses 1 at ~0.087s, peaks at ~1.23 (0.15s), settles by ~0.5s. */
private fun sprung(seconds: Float) = 1f - exp(-9f * seconds) * cos(18f * seconds)

/** First zero-crossing time where [sprung] reaches 1. */
private const val SPRUNG_SECONDS = 0.087f

/** Release kickback angle (degrees) and bounce decay duration after a squeeze. */
private const val KICK_DEGREES = 6f
private const val BOUNCE_SECONDS = 0.7f

/** Button scale reduction while pressed. */
private const val SHRINK = 0.05f

private fun buttonScale(give: Float, amount: Float) = 1f + amount * give

/** Normalized opening threshold where claw tremble begins. */
private const val TREMBLE_FROM = 0.6f

/** Haptic tick interval (seconds) at start and peak of tremble. */
private const val TREMBLE_TICK_SLOW_SECONDS = 0.22f
private const val TREMBLE_TICK_FAST_SECONDS = 0.08f

/** Ease-out quad mapping hold charge [0, 1] to claw opening progress. */
private fun opened(charge: Float) = 1f - (1f - charge) * (1f - charge)

/** Tremble intensity [0, 1], ramping quadratically above [TREMBLE_FROM]. */
private fun trembling(charge: Float): Float {
    val p = ((opened(charge) - TREMBLE_FROM) / (1f - TREMBLE_FROM)).coerceIn(0f, 1f)
    return p * p
}

/** Min and max fingertip impact overshoot angles (degrees) on snap. */
private const val HIT_SOFT_DEGREES = 1.5f
private const val HIT_DEGREES = 3.5f

/** Total snap and particle burst duration (seconds). */
private const val SNAP_SECONDS = 1.05f

/** Central flash rise and decay durations (seconds); decay scales with snap force. */
private const val FLASH_UP_SECONDS = 0.06f
private const val FLASH_AWAY_SECONDS = 0.3f

/** Grace period after snap to keep the starting state active while the VPN service boots. */
private const val GRIP_MILLIS = 1000L

/**
 * Runs [step] each frame with delta seconds (clamped to 1/30s to prevent skipping across
 * frame stalls) until [step] returns false. Respects [MotionDurationScale].
 */
private suspend fun eachFrame(step: (Float) -> Boolean) {
    val speed = coroutineContext[MotionDurationScale]?.scaleFactor ?: 1f
    var last = withFrameNanos { it }
    while (true) {
        val now = withFrameNanos { it }
        val seconds = ((now - last) / 1e9f).coerceAtMost(1f / 30)
        last = now
        // Complete immediately when animator duration scale is 0.
        if (!step(if (speed > 0f) seconds / speed else Float.MAX_VALUE)) return
    }
}

/** Animates linearly toward [target] (0 or 1) at rates determined by [upSeconds] and [downSeconds]. */
@Composable
fun steadyFloat(target: Float, upSeconds: Float, downSeconds: Float): State<Float> {
    val value = remember { mutableFloatStateOf(target) }
    LaunchedEffect(target) {
        eachFrame { step ->
            value.floatValue = if (target > value.floatValue) {
                (value.floatValue + step / upSeconds).coerceAtMost(target)
            } else {
                (value.floatValue - step / downSeconds).coerceAtLeast(target)
            }
            value.floatValue != target
        }
    }
    return value
}

/**
 * Shared state between [ConnectButton] and [SnapOverlay] so the snap animation and particle
 * burst can render in a root overlay without being clipped by parent cards.
 */
@Stable
class ClawSnap {
    /** Fingertip contact position in root coordinates. */
    var center by mutableStateOf(Offset.Unspecified)

    /** Monotonic counter incremented on each snap to trigger effects. */
    var shots by mutableIntStateOf(0)
        private set

    /** Normalized hold duration [0, 1] before release. */
    var power by mutableFloatStateOf(0f)
        private set

    /** Quadratic snap intensity [0, 1] so short holds stay subtle compared to full holds. */
    val force get() = power * power

    /** Finger separation angle (degrees) at release. */
    var from by mutableFloatStateOf(0f)
        private set

    /** True when release triggered connect (plays particle burst); false when released off-button. */
    var burst by mutableStateOf(false)
        private set

    /** Particle lifetime multiplier scaled by [force]. */
    val lasting get() = lerp(0.55f, 1f, force)

    /** Elapsed snap time in seconds, up to [SNAP_SECONDS]. */
    var seconds by mutableFloatStateOf(SNAP_SECONDS)
        internal set

    /** Time for fingers to close, scaled by release angle [from]. */
    val shutSeconds get() = lerp(0.04f, 0.075f, (from / WIDE_DEGREES).coerceIn(0f, 1f))

    fun fire(power: Float, from: Float, burst: Boolean) {
        this.power = power
        this.from = from
        this.burst = burst
        seconds = 0f
        shots++
    }

    /** Finger angle during snap: cubic close to impact, then damped cosine ring-out. */
    fun degrees(): Float {
        if (seconds >= SNAP_SECONDS) return 0f
        val shut = shutSeconds
        val hit = lerp(HIT_SOFT_DEGREES, HIT_DEGREES, force)
        if (seconds < shut) {
            val p = seconds / shut
            return lerp(from, -hit, p * p * p)
        }
        val t = seconds - shut
        return -hit * exp(-16f * t) * cos(34f * t)
    }
}

/** Unit four-pointed star path (radius 1, centered at origin). */
private val StarPath = Path().apply {
    val c = 0.26f
    moveTo(0f, -1f)
    quadraticTo(c, -c, 1f, 0f)
    quadraticTo(c, c, 0f, 1f)
    quadraticTo(-c, c, -1f, 0f)
    quadraticTo(-c, -c, 0f, -1f)
    close()
}

private fun DrawScope.star(center: Offset, radius: Float, color: Color, degrees: Float = 0f) {
    if (radius <= 0f) return
    withTransform({
        translate(center.x, center.y)
        rotate(degrees, Offset.Zero)
        scale(radius, radius, Offset.Zero)
    }) { drawPath(StarPath, color) }
}

/** Back-out easing curve (overshoots 1 slightly before settling). */
private fun backOut(x: Float): Float {
    val t = x.coerceIn(0f, 1f) - 1f
    return 1f + 2.7f * t * t * t + 1.7f * t * t
}

/**
 * Interactive VPN toggle button rendered with the animated claw logo.
 *
 * - Disconnected: holding opens the claw up to [WIDE_DEGREES] with haptics/tremble;
 *   releasing snaps shut and connects (with particle burst if released on-button).
 * - Connecting: orbiting comets circle the button until [connected] is true.
 * - Connected: holding squeezes the claw inward on a spring; releasing disconnects
 *   with a spring kickback.
 */
@Composable
fun ConnectButton(
    status: VpnState.Status,
    connected: Boolean,
    snap: ClawSnap,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val view = LocalView.current
    val color by animateColorAsState(if (status.active) cs.primary else cs.surfaceContainerHighest, label = "button")
    val onColor by animateColorAsState(if (status.active) cs.onPrimary else cs.onSurfaceVariant, label = "onButton")

    // The hold: 0 when the finger lands, 1 at the limit.
    var pressed by remember { mutableStateOf(false) }
    var charge by remember { mutableFloatStateOf(0f) }
    // The same hold for the button's size: its own clock, whatever the claw's is.
    var give by remember { mutableFloatStateOf(0f) }
    // The hold squeezes the claw (the node was running when the finger landed) or opens it.
    var squeezing by remember { mutableStateOf(false) }
    // Near the limit the fingers strain and tremble, harder the nearer,
    // to say how strong the snap will be. The tremble's own time, in
    // seconds, and how many ticks it has given the finger.
    var strain by remember { mutableFloatStateOf(0f) }
    var ticks by remember { mutableFloatStateOf(0f) }
    LaunchedEffect(pressed) {
        eachFrame { step ->
            give = if (pressed) {
                (give + step / HOLD_SECONDS).coerceAtMost(1f)
            } else {
                (give - step / 0.15f).coerceAtLeast(0f)
            }
            if (pressed && squeezing) {
                val before = charge
                charge = (charge + step / SQUEEZE_SECONDS).coerceAtMost(1f)
                // One click, when the spring gets there.
                val there = SPRUNG_SECONDS / SQUEEZE_SECONDS
                if (before < there && charge >= there) view.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
                true
            } else if (pressed) {
                val before = charge
                charge = (charge + step / HOLD_SECONDS).coerceAtMost(1f)
                val hard = trembling(charge)
                var tick = (before * 3).toInt() != (charge * 3).toInt()
                if (hard > 0f) {
                    strain += step
                    // The ticks come faster as the tremble grows.
                    val beat = ticks.toInt()
                    ticks += step / lerp(TREMBLE_TICK_SLOW_SECONDS, TREMBLE_TICK_FAST_SECONDS, hard)
                    tick = tick || ticks.toInt() != beat
                }
                // The claw clicks as it opens, and harder at the limit.
                when {
                    before < 1f && charge == 1f -> view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
                    tick -> view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                }
                true
            } else {
                strain = 0f
                ticks = 0f
                charge = (charge - step / 0.15f).coerceAtLeast(0f)
                charge > 0f || give > 0f
            }
        }
    }

    // After a snap the claw waits for the node to start.
    var grip by remember { mutableStateOf(false) }
    LaunchedEffect(snap.shots) {
        if (snap.shots == 0) return@LaunchedEffect
        delay(GRIP_MILLIS)
        grip = false
    }
    // A squeezed claw let go: how hard it was squeezed and how far the
    // button had grown (0 to 1), and the seconds since, up to BOUNCE_SECONDS.
    var bounces by remember { mutableIntStateOf(0) }
    var bounceFrom by remember { mutableFloatStateOf(0f) }
    var giveFrom by remember { mutableFloatStateOf(0f) }
    var bounce by remember { mutableFloatStateOf(BOUNCE_SECONDS) }
    LaunchedEffect(bounces) {
        if (bounces == 0) return@LaunchedEffect
        eachFrame { step ->
            bounce = (bounce + step).coerceAtMost(BOUNCE_SECONDS)
            bounce < BOUNCE_SECONDS
        }
    }
    // The spring the bounce swings on: 1 at first, then around 0, less and less.
    // How far the squeeze's spring has pressed the fingers and the button in: 1 once settled.
    fun squeezed() = sprung(charge * SQUEEZE_SECONDS)
    fun swing() = if (bounce < BOUNCE_SECONDS) exp(-8f * bounce) * cos(20f * bounce) else 0f
    fun degrees(): Float {
        if (squeezing) {
            // Let go, the fingers kick open past the logo's pose and swing back to it.
            val kick = if (bounce < BOUNCE_SECONDS) bounceFrom * exp(-8f * bounce) * sin(20f * bounce) else 0f
            return -SQUEEZE_DEGREES * (squeezed() + bounceFrom * swing()) + KICK_DEGREES * kick
        }
        // The tremble is in the fingers' angle only, and uneven: two rates that never line up.
        val shiver = trembling(charge) * (1.5f * sin(strain * 88f) + 0.8f * sin(strain * 145f))
        return WIDE_DEGREES * opened(charge) + shiver + snap.degrees()
    }

    val state by rememberUpdatedState(status)
    val connect by rememberUpdatedState(onConnect)
    val disconnect by rememberUpdatedState(onDisconnect)
    // The release always plays: a squeezed claw bounces back, an open one
    // snaps shut. Only a release that [acts] also switches the node, with
    // the burst and the haptic that go with it.
    fun letGo(power: Float, acts: Boolean) {
        if (squeezing) {
            bounceFrom = squeezed()
            giveFrom = squeezed()
            give = 0f
            bounce = 0f
            bounces++
            charge = 0f
            if (acts) {
                view.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
                disconnect()
            }
        } else {
            snap.fire(power, degrees(), burst = acts)
            charge = 0f
            give = 0f
            strain = 0f
            ticks = 0f
            if (acts) {
                grip = true
                view.performHapticFeedback(
                    if (power > 0.6f) HapticFeedbackConstants.LONG_PRESS else HapticFeedbackConstants.CONTEXT_CLICK,
                )
                connect()
            }
        }
    }

    val starting = (status.active || grip) && !connected
    // The logo's sparkles come out once the node is connected.
    val arrived = steadyFloat(if (connected) 1f else 0f, upSeconds = 0.5f, downSeconds = 0.2f)
    // The comets come in once the burst has left, and fly off as the node connects.
    val orbit = steadyFloat(
        if (starting && snap.seconds > snap.shutSeconds + 0.12f) 1f else 0f,
        upSeconds = 0.22f,
        downSeconds = 0.3f,
    )
    val orbiting by remember { derivedStateOf { orbit.value > 0f } }
    val label = stringResource(if (status.active) R.string.disconnect else R.string.connect)

    Box(Modifier.size(ConnectStageSize), contentAlignment = Alignment.Center) {
        if (orbiting) Comets(cs.primary, orbit, Modifier.fillMaxSize())
        Surface(
            shape = CircleShape,
            color = color,
            shadowElevation = if (status.active) 6.dp else 0.dp,
            modifier = Modifier
                .size(ConnectButtonSize)
                .onGloballyPositioned {
                    snap.center = it.positionInRoot() +
                        Offset(it.size.width / 2f, it.size.height / 2f) +
                        ClawShape.Pinch * (it.size.width / ICON_SPAN)
                }
                .graphicsLayer {
                    // The button gives under the finger and jumps with the
                    // blow; under a squeeze it springs in, and bounces back.
                    val t = snap.seconds - snap.shutSeconds
                    val blow = if (t > 0f) 0.05f * lerp(0.3f, 1f, snap.force) * exp(-9f * t) * cos(22f * t) else 0f
                    val s = if (squeezing) {
                        buttonScale(squeezed() + giveFrom * swing(), -SHRINK)
                    } else {
                        buttonScale(give, -SHRINK) + blow
                    }
                    scaleX = s
                    scaleY = s
                }
                .pointerInput(Unit) {
                    awaitEachGesture {
                        val down = awaitFirstDown()
                        down.consume()
                        squeezing = state.active
                        bounce = BOUNCE_SECONDS
                        pressed = true
                        // The button stays pressed wherever the finger goes
                        // (its moves are taken, so nothing scrolls under it);
                        // only a release on the button acts.
                        var acts = false
                        try {
                            while (true) {
                                val change = awaitPointerEvent().changes.firstOrNull { it.id == down.id } ?: break
                                change.consume()
                                if (!change.pressed) {
                                    val r = size.width / 2f
                                    acts = (change.position - Offset(r, size.height / 2f)).getDistance() <= r + viewConfiguration.touchSlop
                                    break
                                }
                            }
                        } finally {
                            // Also when the gesture is cancelled: the claw is let go without acting.
                            pressed = false
                            letGo(charge, acts)
                        }
                    }
                }
                .semantics(mergeDescendants = true) {
                    role = Role.Switch
                    contentDescription = label
                    toggleableState = ToggleableState(status.active)
                    onClick {
                        squeezing = state.active
                        letGo(0.3f, acts = true)
                        true
                    }
                },
        ) {
            Canvas(Modifier.fillMaxSize()) {
                claw(degrees(), onColor)
                logoSparkles(arrived.value * 0.5f, onColor)
            }
        }
    }
}

/**
 * Two comets with fading tails, circling the button while the node
 * starts. [shown] is 1 while they circle: they come in from a little
 * further out, and leave the same way, fading.
 */
@Composable
private fun Comets(color: Color, shown: State<Float>, modifier: Modifier = Modifier) {
    val turn by rememberInfiniteTransition(label = "comets").animateFloat(
        0f,
        360f,
        infiniteRepeatable(tween(1100, easing = LinearEasing)),
        label = "turn",
    )
    Canvas(modifier) {
        val s = shown.value
        val away = (1f - s) * (1f - s)
        val radius = ConnectButtonSize.toPx() / 2 + 9.dp.toPx() + 16.dp.toPx() * away
        val tail = 110f
        val brush = Brush.sweepGradient(
            0f to Color.Transparent,
            tail / 360f to color.copy(alpha = s),
            tail / 360f + 0.001f to Color.Transparent,
            center = center,
        )
        for (i in 0..1) {
            rotate(turn + i * 180f) {
                drawArc(
                    brush = brush,
                    startAngle = 0f,
                    sweepAngle = tail,
                    useCenter = false,
                    topLeft = center - Offset(radius, radius),
                    size = Size(radius * 2, radius * 2),
                    style = Stroke(3.dp.toPx()),
                )
                val head = tail * PI.toFloat() / 180f
                star(center + Offset(cos(head) * radius, sin(head) * radius), 7.dp.toPx() * s, color.copy(alpha = s), tail)
            }
        }
    }
}

/** The claw with its fingers [degrees] apart from the logo's pose, the canvas being the icon. */
private fun DrawScope.claw(degrees: Float, color: Color) {
    val unit = size.minDimension / ICON_SPAN
    withTransform({
        translate(center.x, center.y)
        scale(unit, unit, Offset.Zero)
    }) {
        rotate(-degrees, ClawShape.Joint) { drawPath(ClawShape.TopFinger, color) }
        rotate(degrees, ClawShape.Joint) { drawPath(ClawShape.RightFinger, color) }
        drawPath(ClawShape.Palm, color)
    }
}

/** A sparkle of the logo: its place and size in the icon's units, from the center. */
private class LogoSparkle(val x: Float, val y: Float, val size: Float, val isStar: Boolean)

private val LogoSparkles = listOf(
    LogoSparkle(-21.1f, -21.1f, 8.4f, true),
    LogoSparkle(-28.4f, -10.2f, 1.9f, false),
    LogoSparkle(22.4f, 21.1f, 6.9f, true),
    LogoSparkle(13.4f, 28.8f, 1.7f, false),
)

/** The logo's sparkles, popping up one after another, [seconds] after the first began. */
private fun DrawScope.logoSparkles(seconds: Float, color: Color) {
    val unit = size.minDimension / ICON_SPAN
    LogoSparkles.forEachIndexed { i, s ->
        val grown = backOut((seconds - i * 0.07f) / 0.28f)
        if (grown <= 0f) return@forEachIndexed
        val at = center + Offset(s.x, s.y) * unit
        val radius = s.size * unit * grown
        // The stars turn into place as they grow; then they are the logo's, and still.
        if (s.isStar) star(at, radius, color, 90f * (1f - grown)) else drawCircle(color, radius, at)
    }
}

/** One sparkle of a full burst; a weaker snap scales it down. Lengths are in dp, times in seconds. */
private class Spark(rnd: Random, index: Int, count: Int) {
    val isStar = index % 5 < 3
    val angle = (index + rnd.nextFloat() * 0.8f) / count * 2f * PI.toFloat()

    /** How far from the fingertips it gets. */
    val reach = if (isStar) lerp(90f, 290f, rnd.nextFloat()) else lerp(60f, 340f, rnd.nextFloat())
    val drag = lerp(5.5f, 8f, rnd.nextFloat())

    /** All sparkles turn the same way around the claw as they slow down, like the arm of a nebula. */
    val swirl = lerp(0.25f, 0.55f, rnd.nextFloat())
    val size = if (isStar) lerp(5f, 15f, rnd.nextFloat().let { it * it }) else lerp(1.5f, 3.2f, rnd.nextFloat())
    val delay = rnd.nextFloat() * 0.04f
    val life = lerp(0.5f, 0.9f, rnd.nextFloat())
    val spin = lerp(-80f, 80f, rnd.nextFloat())
    val phase = rnd.nextFloat() * 6f
    val tone = rnd.nextInt(3)
}

/**
 * Runs the clock of [snap] and draws what the blow strikes between the
 * fingertips: a flash, rings and a burst of the logo's sparkles, more of
 * them and further the longer the claw was held open. Put it over the
 * screen's content, filling the root.
 */
@Composable
fun SnapOverlay(snap: ClawSnap, modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    val tones = listOf(cs.primary, cs.tertiary, cs.onPrimaryContainer)
    val flash = cs.tertiary
    val sparks = remember(snap.shots) {
        val rnd = Random(snap.shots)
        // A tap throws a few sparkles, a hold to the limit the whole starburst.
        val count = (3 + 39 * snap.force).roundToInt()
        List(count) { Spark(rnd, it, count) }
    }
    LaunchedEffect(snap.shots) {
        if (snap.shots == 0) return@LaunchedEffect
        eachFrame { step ->
            snap.seconds = (snap.seconds + step).coerceAtMost(SNAP_SECONDS)
            snap.seconds < SNAP_SECONDS
        }
    }
    var origin by remember { mutableStateOf(Offset.Zero) }
    Canvas(modifier.fillMaxSize().onGloballyPositioned { origin = it.positionInRoot() }) {
        // The burst starts when the fingertips hit.
        val t = snap.seconds - snap.shutSeconds
        if (!snap.burst || snap.seconds >= SNAP_SECONDS || t <= 0f || !snap.center.isSpecified) return@Canvas
        val at = snap.center - origin
        val force = snap.force
        val far = lerp(0.22f, 1f, force)
        val lasting = snap.lasting

        val rings = if (force > 0.45f) 2 else 1
        for (i in 0 until rings) {
            val p = ((t - i * 0.08f * lasting) / (0.45f * lasting)).coerceIn(0f, 1f)
            if (p <= 0f || p >= 1f) continue
            val out = 1f - (1f - p) * (1f - p) * (1f - p)
            drawCircle(
                color = cs.primary.copy(alpha = (1f - p) * (lerp(0.3f, 0.6f, force) - i * 0.25f)),
                radius = out * lerp(22f + i * 18, 140f + i * 60, force).dp.toPx(),
                center = at,
                style = Stroke(lerp(lerp(2.5f, 5f, force).dp.toPx(), 0.5.dp.toPx(), p)),
            )
        }

        for (s in sparks) {
            val age = t - s.delay
            val life = s.life * lasting
            if (age <= 0f || age >= life) continue
            val p = age / life
            val gone = 1f - exp(-s.drag * age)
            val a = s.angle + s.swirl * gone
            val dist = 4.dp.toPx() + s.reach.dp.toPx() * far * gone
            val where = at + Offset(cos(a) * dist, sin(a) * dist)
            // It pops out, twinkles, then shrinks and fades away.
            val grow = (p / 0.12f).coerceAtMost(1f)
            val fade = ((1f - p) / 0.5f).coerceAtMost(1f)
            val twinkle = 0.8f + 0.2f * sin(age * 16f + s.phase)
            val size = s.size.dp.toPx() * lerp(0.5f, 1f, force) * grow * (0.4f + 0.6f * fade) * twinkle
            val color = tones[s.tone].copy(alpha = fade)
            if (s.isStar) star(where, size, color, s.spin * age) else drawCircle(color, size, where)
        }

        // The flash: up at once, then it turns and shrinks away.
        val up = (t / FLASH_UP_SECONDS).coerceAtMost(1f)
        val away = ((t - FLASH_UP_SECONDS) / (FLASH_AWAY_SECONDS * lasting)).coerceIn(0f, 1f)
        val big = lerp(10f, 38f, force).dp.toPx()
        star(at, big * backOut(up) * (1f - away) * (1f - away), flash, 60f * away)
        star(at, big * 0.45f * up * (1f - away), Color.White.copy(alpha = 1f - away), 60f * away)
    }
}
