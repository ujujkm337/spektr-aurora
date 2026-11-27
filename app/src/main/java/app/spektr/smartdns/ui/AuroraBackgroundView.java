package app.spektr.smartdns.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.RadialGradient;
import android.graphics.Shader;
import android.os.SystemClock;
import android.view.View;

/**
 * Custom 60fps Aurora Borealis background shader inspired by Theme #6 ("Aurora Borealis"):
 * Deep arctic midnight (#050816) with rising emerald (#10B981), indigo (#6366F1),
 * and boreal magenta (#EC4899) northern lights curtains when active.
 */
public final class AuroraBackgroundView extends View {

    private final Paint bgPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint orbPaint1 = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint orbPaint2 = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint orbPaint3 = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint starPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    private static final int STAR_COUNT = 36;
    private final float[] starX = new float[STAR_COUNT];
    private final float[] starY = new float[STAR_COUNT];
    private final float[] starPhase = new float[STAR_COUNT];
    private final float[] starRadius = new float[STAR_COUNT];

    private float targetIntensity = 0f; // 0 = disconnected, 0.55 = connecting, 1.0 = connected
    private float currentIntensity = 0f;
    private long startTimeMs;

    public AuroraBackgroundView(Context context) {
        super(context);
        this.startTimeMs = SystemClock.uptimeMillis();
        // Deterministic pleasant star distribution
        long seed = 421337L;
        for (int i = 0; i < STAR_COUNT; i++) {
            seed = (seed * 1664525L + 1013904223L) & 0xFFFFFFFFL;
            starX[i] = (seed % 1000) / 1000f;
            seed = (seed * 1664525L + 1013904223L) & 0xFFFFFFFFL;
            starY[i] = ((seed % 650) / 1000f); // upper 65% of sky
            seed = (seed * 1664525L + 1013904223L) & 0xFFFFFFFFL;
            starPhase[i] = (float) ((seed % 628) / 100.0);
            starRadius[i] = 1.0f + (i % 3) * 0.65f;
        }
        starPaint.setColor(Color.WHITE);
    }

    public void setAuroraActive(boolean connected, boolean connecting) {
        if (connected) {
            targetIntensity = 1.0f;
        } else if (connecting) {
            targetIntensity = 0.58f;
        } else {
            targetIntensity = 0.0f;
        }
        postInvalidateOnAnimation();
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (w > 0 && h > 0) {
            bgPaint.setShader(new LinearGradient(
                    0, 0, 0, h,
                    new int[]{0xFF040713, 0xFF050816, 0xFF080E24},
                    new float[]{0f, 0.6f, 1f},
                    Shader.TileMode.CLAMP
            ));
        }
    }

    @Override
    protected void onDraw(Canvas canvas) {
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;

        // Smooth exponential interpolation toward target intensity
        float diff = targetIntensity - currentIntensity;
        if (Math.abs(diff) > 0.002f) {
            currentIntensity += diff * 0.065f;
        } else {
            currentIntensity = targetIntensity;
        }

        // 1. Arctic night sky base (#050816)
        canvas.drawRect(0, 0, w, h, bgPaint);

        float t = (SystemClock.uptimeMillis() - startTimeMs) / 1000f;
        float density = getResources().getDisplayMetrics().density;

        // 2. Subtle twinkling polar stars
        for (int i = 0; i < STAR_COUNT; i++) {
            float twinkle = 0.25f + 0.75f * (0.5f + 0.5f * (float) Math.sin(t * 1.3f + starPhase[i]));
            int alpha = (int) ((28 + 52 * currentIntensity) * twinkle);
            starPaint.setAlpha(Math.min(255, Math.max(8, alpha)));
            canvas.drawCircle(starX[i] * w, starY[i] * h, starRadius[i] * density * 0.55f, starPaint);
        }

        // 3. Rising Aurora Borealis waves (Emerald #10B981 + Indigo #6366F1 + Boreal Pink #EC4899)
        // Disconnected: low horizon glow (~0.18 alpha). Connected: rises upward & blooms (~0.68 alpha).
        float liftY = currentIntensity * (h * 0.19f);
        float baseAlpha = 0.20f + 0.54f * currentIntensity;

        // Wave 1: Emerald Borealis (#10B981)
        float cx1 = w * (0.26f + 0.12f * (float) Math.sin(t * 0.55f));
        float cy1 = h * 0.88f - liftY + (float) Math.cos(t * 0.7f) * (18f * density);
        float r1 = w * (0.68f + 0.18f * currentIntensity);
        int a1 = (int) (255 * Math.min(1f, baseAlpha * 0.88f));
        orbPaint1.setShader(new RadialGradient(
                cx1, cy1, Math.max(10f, r1),
                Color.argb(a1, 16, 185, 129),
                Color.argb(0, 16, 185, 129),
                Shader.TileMode.CLAMP
        ));
        canvas.drawCircle(cx1, cy1, r1, orbPaint1);

        // Wave 2: Cosmic Indigo Borealis (#6366F1)
        float cx2 = w * (0.52f + 0.10f * (float) Math.cos(t * 0.48f + 1.1f));
        float cy2 = h * 0.80f - liftY * 1.15f + (float) Math.sin(t * 0.62f) * (22f * density);
        float r2 = w * (0.74f + 0.20f * currentIntensity);
        int a2 = (int) (255 * Math.min(1f, baseAlpha * 0.92f));
        orbPaint2.setShader(new RadialGradient(
                cx2, cy2, Math.max(10f, r2),
                Color.argb(a2, 99, 102, 241),
                Color.argb(0, 99, 102, 241),
                Shader.TileMode.CLAMP
        ));
        canvas.drawCircle(cx2, cy2, r2, orbPaint2);

        // Wave 3: Boreal Magenta-Violet (#EC4899)
        float cx3 = w * (0.78f + 0.11f * (float) Math.sin(t * 0.42f + 2.4f));
        float cy3 = h * 0.90f - liftY * 0.85f + (float) Math.cos(t * 0.52f + 0.8f) * (16f * density);
        float r3 = w * (0.62f + 0.16f * currentIntensity);
        int a3 = (int) (255 * Math.min(1f, baseAlpha * 0.68f));
        orbPaint3.setShader(new RadialGradient(
                cx3, cy3, Math.max(10f, r3),
                Color.argb(a3, 236, 72, 153),
                Color.argb(0, 236, 72, 153),
                Shader.TileMode.CLAMP
        ));
        canvas.drawCircle(cx3, cy3, r3, orbPaint3);

        // Keep animating smoothly while visible
        if (isAttachedToWindow()) {
            postInvalidateOnAnimation();
        }
    }
}
