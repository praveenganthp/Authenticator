package com.secureauth.app

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.secureauth.core.designsystem.rememberReduceMotion
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Cinema-grade animated Obsidian-Blue Splash Screen with multi-beat choreography:
 * 1. Bouncy spring shield reveal + expanding blue shockwave pulse ring.
 * 2. Continuous dual counter-rotating electric-blue TOTP orbit arcs + breathing glow.
 * 3. Staggered wordmark rise + smooth sliding progress pill.
 *
 * Waits briefly after first frame so the OS Android 12+ splash never masks the entrance.
 * Respects system reduced-motion setting (`rememberReduceMotion()`).
 */
@Composable
fun SecureAuthSplashScreen(
    onFinished: () -> Unit,
) {
    val reduceMotion = rememberReduceMotion()

    val shieldScale = remember { Animatable(if (reduceMotion) 1f else 0.52f) }
    val shieldAlpha = remember { Animatable(if (reduceMotion) 1f else 0f) }
    val ringExpand = remember { Animatable(if (reduceMotion) 1f else 0f) }
    val wordmarkAlpha = remember { Animatable(if (reduceMotion) 1f else 0f) }
    val wordmarkOffsetY = remember { Animatable(if (reduceMotion) 0f else 28f) }
    val subtitleAlpha = remember { Animatable(if (reduceMotion) 1f else 0f) }

    val infinite = rememberInfiniteTransition(label = "splashInfinite")
    val outerOrbitAngle by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 3600, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "outerOrbit",
    )
    val innerOrbitAngle by infinite.animateFloat(
        initialValue = 360f,
        targetValue = 0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2800, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "innerOrbit",
    )
    val glowPulse by infinite.animateFloat(
        initialValue = 0.78f,
        targetValue = 1.18f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "glowPulse",
    )
    val progressSlide by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1100, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "progressSlide",
    )

    LaunchedEffect(Unit) {
        if (reduceMotion) {
            delay(350L)
            onFinished()
            return@LaunchedEffect
        }
        // Let Android 12+ system splash finish dismissing so Beat 1 starts visibly from frame 0
        delay(120L)

        // Beat 1: Shield spring entrance + expanding pulse shockwave
        launch { shieldAlpha.animateTo(1f, tween(380, easing = FastOutSlowInEasing)) }
        launch {
            shieldScale.animateTo(
                1f,
                spring(
                    dampingRatio = Spring.DampingRatioMediumBouncy,
                    stiffness = Spring.StiffnessLow,
                ),
            )
        }
        launch { ringExpand.animateTo(1f, tween(900, easing = FastOutSlowInEasing)) }

        // Beat 2: Staggered wordmark rise
        delay(280L)
        launch { wordmarkAlpha.animateTo(1f, tween(450, easing = FastOutSlowInEasing)) }
        launch { wordmarkOffsetY.animateTo(0f, tween(500, easing = FastOutSlowInEasing)) }

        // Beat 3: Subtitle reveal + hold briefly to showcase orbiting TOTP ring motion
        delay(280L)
        launch { subtitleAlpha.animateTo(1f, tween(400, easing = FastOutSlowInEasing)) }
        delay(1450L)
        onFinished()
    }

    val blueGlow = Color(0xFF2563EB)
    val skyBlue = Color(0xFF60A5FA)
    val deepRoyal = Color(0xFF1D4ED8)
    val pulse = if (reduceMotion) 1f else glowPulse
    val outerRot = if (reduceMotion) 0f else outerOrbitAngle
    val innerRot = if (reduceMotion) 0f else innerOrbitAngle

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xFF05070D))
            .semantics { contentDescription = "SecureAuth starting" },
        contentAlignment = Alignment.Center,
    ) {
        // Atmospheric animated blue radial aura + dual counter-rotating orbit arcs + shockwave ring
        Canvas(modifier = Modifier.fillMaxSize()) {
            val center = Offset(size.width * 0.5f, size.height * 0.43f)
            val glowRadius = size.minDimension * 0.58f * pulse

            // Top atmospheric aura
            drawRect(
                brush = Brush.radialGradient(
                    colors = listOf(
                        deepRoyal.copy(alpha = 0.45f),
                        Color(0xFF0B1E4A).copy(alpha = 0.22f),
                        Color.Transparent,
                    ),
                    center = Offset(size.width * 0.5f, 0f),
                    radius = size.maxDimension * 0.55f,
                ),
            )

            // Breathing central shield halo
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        blueGlow.copy(alpha = 0.52f * shieldAlpha.value),
                        deepRoyal.copy(alpha = 0.18f * shieldAlpha.value),
                        Color.Transparent,
                    ),
                    center = center,
                    radius = glowRadius,
                ),
                center = center,
                radius = glowRadius,
            )

            // Expanding one-shot shockwave ring on startup
            if (ringExpand.value in 0.01f..0.99f) {
                val shockRadius = size.minDimension * (0.18f + 0.34f * ringExpand.value)
                drawCircle(
                    color = skyBlue.copy(alpha = (1f - ringExpand.value) * 0.55f),
                    radius = shockRadius,
                    center = center,
                    style = Stroke(width = 2.5.dp.toPx()),
                )
            }

            // Inner counter-rotating TOTP time arc
            val rInner = size.minDimension * 0.25f
            rotate(degrees = innerRot, pivot = center) {
                drawArc(
                    color = skyBlue.copy(alpha = 0.55f * shieldAlpha.value),
                    startAngle = 0f,
                    sweepAngle = 110f,
                    useCenter = false,
                    topLeft = Offset(center.x - rInner, center.y - rInner),
                    size = Size(rInner * 2, rInner * 2),
                    style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
                )
                drawArc(
                    color = blueGlow.copy(alpha = 0.35f * shieldAlpha.value),
                    startAngle = 180f,
                    sweepAngle = 80f,
                    useCenter = false,
                    topLeft = Offset(center.x - rInner, center.y - rInner),
                    size = Size(rInner * 2, rInner * 2),
                    style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
                )
            }

            // Outer rotating orbit arc with luminous node dots
            val rOuter = size.minDimension * 0.33f
            rotate(degrees = outerRot, pivot = center) {
                drawArc(
                    color = skyBlue.copy(alpha = 0.40f * shieldAlpha.value),
                    startAngle = -50f,
                    sweepAngle = 100f,
                    useCenter = false,
                    topLeft = Offset(center.x - rOuter, center.y - rOuter),
                    size = Size(rOuter * 2, rOuter * 2),
                    style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round),
                )
                drawArc(
                    color = skyBlue.copy(alpha = 0.40f * shieldAlpha.value),
                    startAngle = 130f,
                    sweepAngle = 100f,
                    useCenter = false,
                    topLeft = Offset(center.x - rOuter, center.y - rOuter),
                    size = Size(rOuter * 2, rOuter * 2),
                    style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round),
                )
                for (deg in listOf(0f, 180f)) {
                    val rad = deg * (PI / 180.0)
                    val dot = Offset(
                        center.x + (rOuter * cos(rad)).toFloat(),
                        center.y + (rOuter * sin(rad)).toFloat(),
                    )
                    drawCircle(
                        color = Color(0xFF93C5FD).copy(alpha = 0.9f * shieldAlpha.value),
                        radius = 3.5.dp.toPx(),
                        center = dot,
                    )
                }
            }
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Image(
                painter = painterResource(id = R.drawable.ic_launcher_shield_fg),
                contentDescription = null,
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .size(156.dp)
                    .scale(shieldScale.value)
                    .alpha(shieldAlpha.value),
            )
            Spacer(modifier = Modifier.height(26.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .alpha(wordmarkAlpha.value)
                    .offset(y = wordmarkOffsetY.value.dp),
            ) {
                Text(
                    text = "Secure",
                    style = MaterialTheme.typography.headlineLarge.copy(
                        fontWeight = FontWeight.Bold,
                        fontSize = 34.sp,
                        letterSpacing = (-0.6).sp,
                    ),
                    color = Color(0xFFF8FAFC),
                )
                Text(
                    text = "Auth",
                    style = MaterialTheme.typography.headlineLarge.copy(
                        fontWeight = FontWeight.Medium,
                        fontSize = 34.sp,
                        letterSpacing = (-0.6).sp,
                    ),
                    color = skyBlue,
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Offline-first authenticator",
                style = MaterialTheme.typography.bodyMedium,
                color = Color(0xFFA8B3C7),
                modifier = Modifier.alpha(subtitleAlpha.value),
            )
        }

        // Sleek animated blue glow pill indicator anchored at the bottom
        Box(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = 52.dp)
                .width(120.dp)
                .height(4.dp)
                .clip(RoundedCornerShape(999.dp))
                .background(Color(0xFF1E293B))
                .alpha(subtitleAlpha.value),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth(0.42f)
                    .height(4.dp)
                    .offset(x = (70f * if (reduceMotion) 0.3f else progressSlide).dp)
                    .clip(RoundedCornerShape(999.dp))
                    .background(
                        Brush.horizontalGradient(
                            listOf(Color(0xFF2563EB), Color(0xFF93C5FD)),
                        ),
                    ),
            )
        }
    }
}
