package app.spektr.smartdns.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.RadialGradient;
import android.graphics.RectF;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.os.SystemClock;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;

import app.spektr.smartdns.vpn.VpnStateBus;

/**
 * The iconic single-button control ("КНОПКА ВКЛ/ВЫКЛ") styled after Aurora Borealis (Theme #6):
 *  - Off: Dark slate glass rgba(15,23,42,0.78), indigo rim, #818CF8 icon, "ВКЛЮЧИТЬ"
 *  - Connecting: Rotating aurora sweep arc + "ЗАПУСК..."
 *  - Connected: Emerald-Indigo aurora core, glowing mint #6EE7B7 border, pulsing halo, "АКТИВЕН"
 */
public final class AuroraPowerButtonView extends View {

    private final Paint haloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pulseRingPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint coreFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint borderPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint iconPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint labelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF arcRect = new RectF();
    private final RectF spinRect = new RectF();

    private VpnStateBus.VpnState state = VpnStateBus.VpnState.DISCONNECTED;
    private float activeAnim = 0f;
    private float pressScale = 1.0f;
    private float targetScale = 1.0f;
    private final long birthMs;

    public AuroraPowerButtonView(Context context) {
        super(context);
        this.birthMs = SystemClock.uptimeMillis();
        setClickable(true);
        setFocusable(true);

        float dp = context.getResources().getDisplayMetrics().density;
        float sp = context.getResources().getDisplayMetrics().scaledDensity;

        borderPaint.setStyle(Paint.Style.STROKE);
        borderPaint.setStrokeWidth(2.2f * dp);

        pulseRingPaint.setStyle(Paint.Style.STROKE);
        pulseRingPaint.setStrokeWidth(1.4f * dp);

        iconPaint.setStyle(Paint.Style.STROKE);
        iconPaint.setStrokeCap(Paint.Cap.ROUND);
        iconPaint.setStrokeWidth(3.0f * dp);

        labelPaint.setTextAlign(Paint.Align.CENTER);
        labelPaint.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        labelPaint.setTextSize(13.5f * sp);
        labelPaint.setLetterSpacing(0.08f);
    }

    public void setVpnState(VpnStateBus.VpnState newState) {
        this.state = newState;
        setContentDescription(newState == VpnStateBus.VpnState.CONNECTED ? "Выключить VPN" : "Включить VPN");
        postInvalidateOnAnimation();
    }

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                targetScale = 0.93f;
                performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                postInvalidateOnAnimation();
                break;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL:
                targetScale = 1.0f;
                postInvalidateOnAnimation();
                break;
        }
        return super.onTouchEvent(event);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;

        float dp = getResources().getDisplayMetrics().density;
        float cx = w * 0.5f;
        float cy = h * 0.5f;

        float targetActive = (state == VpnStateBus.VpnState.CONNECTED) ? 1.0f
                : (state == VpnStateBus.VpnState.CONNECTING ? 0.5f : 0.0f);
        activeAnim += (targetActive - activeAnim) * 0.10f;
        pressScale += (targetScale - pressScale) * 0.24f;

        float t = (SystemClock.uptimeMillis() - birthMs) / 1000f;
        float coreRadius = Math.min(w, h) * 0.365f; // ~176dp core inside ~240dp view

        canvas.save();
        canvas.scale(pressScale, pressScale, cx, cy);

        // 1. Ambient Aurora Outer Halo when active/connecting
        if (activeAnim > 0.01f) {
            float breath = 1.0f + 0.055f * (float) Math.sin(t * 2.2f);
            float haloRadius = coreRadius * 1.36f * breath;
            int haloAlpha = (int) (135 * activeAnim);
            haloPaint.setShader(new RadialGradient(
                    cx, cy, haloRadius,
                    new int[]{
                            Color.argb(haloAlpha, 99, 102, 241),
                            Color.argb((int) (haloAlpha * 0.65f), 16, 185, 129),
                            Color.argb(0, 16, 185, 129)
                    },
                    new float[]{0.45f, 0.75f, 1.0f},
                    Shader.TileMode.CLAMP
            ));
            canvas.drawCircle(cx, cy, haloRadius, haloPaint);

            // Expanding sonar-aurora ripple ring
            float phase = (t * 0.55f) % 1.0f;
            float ringR = coreRadius * (1.02f + 0.30f * phase);
            int ringAlpha = (int) ((1.0f - phase) * 95 * activeAnim);
            pulseRingPaint.setColor(Color.argb(ringAlpha, 110, 231, 183));
            canvas.drawCircle(cx, cy, ringR, pulseRingPaint);
        }

        // 2. Core Circular Button Fill
        int cTop = blendColors(Color.argb(205, 15, 23, 42), Color.argb(235, 16, 78, 74), activeAnim);
        int cBot = blendColors(Color.argb(225, 10, 15, 30), Color.argb(235, 45, 48, 125), activeAnim);
        coreFillPaint.setShader(new LinearGradient(
                cx - coreRadius, cy - coreRadius,
                cx + coreRadius, cy + coreRadius,
                cTop, cBot,
                Shader.TileMode.CLAMP
        ));
        canvas.drawCircle(cx, cy, coreRadius, coreFillPaint);

        // 3. Rim Border (#6366F1 at 35% off -> #6EE7B7 glowing mint on)
        int borderColor = blendColors(Color.argb(95, 99, 102, 241), 0xFF6EE7B7, activeAnim);
        borderPaint.setColor(borderColor);
        canvas.drawCircle(cx, cy, coreRadius, borderPaint);

        // If CONNECTING, draw rotating aurora spinner arc
        if (state == VpnStateBus.VpnState.CONNECTING) {
            spinRect.set(cx - coreRadius, cy - coreRadius, cx + coreRadius, cy + coreRadius);
            borderPaint.setColor(0xFF34D399);
            float startDeg = (t * 260f) % 360f;
            canvas.drawArc(spinRect, startDeg, 105f, false, borderPaint);
        }

        // 4. Power Symbol Icon (SVG equivalent: vertical stem + open 280° arc)
        int fgColor = blendColors(0xFF818CF8, 0xFFFFFFFF, activeAnim);
        iconPaint.setColor(fgColor);
        float iconCy = cy - 13f * dp;
        float iconR = 18.5f * dp;
        arcRect.set(cx - iconR, iconCy - iconR, cx + iconR, iconCy + iconR);
        canvas.drawArc(arcRect, -50f, 280f, false, iconPaint);
        canvas.drawLine(cx, iconCy - iconR - 3f * dp, cx, iconCy - 1f * dp, iconPaint);

        // 5. State Label inside button
        labelPaint.setColor(fgColor);
        String label = (state == VpnStateBus.VpnState.CONNECTED) ? "АКТИВЕН"
                : (state == VpnStateBus.VpnState.CONNECTING ? "ЗАПУСК..." : "ВКЛЮЧИТЬ");
        canvas.drawText(label, cx, cy + 28f * dp, labelPaint);

        canvas.restore();

        if (isAttachedToWindow() && (state != VpnStateBus.VpnState.DISCONNECTED
                || activeAnim > 0.005f || Math.abs(pressScale - targetScale) > 0.003f)) {
            postInvalidateOnAnimation();
        }
    }

    private static int blendColors(int c1, int c2, float ratio) {
        float r = Math.max(0f, Math.min(1f, ratio));
        float ir = 1f - r;
        int a = (int) (Color.alpha(c1) * ir + Color.alpha(c2) * r);
        int red = (int) (Color.red(c1) * ir + Color.red(c2) * r);
        int g = (int) (Color.green(c1) * ir + Color.green(c2) * r);
        int b = (int) (Color.blue(c1) * ir + Color.blue(c2) * r);
        return Color.argb(a, red, g, b);
    }
}
