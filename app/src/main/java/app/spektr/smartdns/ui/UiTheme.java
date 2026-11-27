package app.spektr.smartdns.ui;

import android.content.Context;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;

/**
 * Aurora Borealis design system tokens & shape builders.
 */
public final class UiTheme {

    public static final int COLOR_BG_NIGHT = 0xFF050816;
    public static final int COLOR_CARD_GLASS = 0xB80F172A;      // rgba(15,23,42,0.72)
    public static final int COLOR_CARD_SOLID = 0xF20B1121;
    public static final int COLOR_BORDER_SUBTLE = 0x24FFFFFF;   // rgba(255,255,255,0.14)
    public static final int COLOR_BORDER_MINT = 0x776EE7B7;
    public static final int COLOR_TEXT_PRIMARY = 0xFFF8FAFC;
    public static final int COLOR_TEXT_SECONDARY = 0xFF94A3B8;
    public static final int COLOR_MINT_GLOW = 0xFF6EE7B7;
    public static final int COLOR_EMERALD = 0xFF10B981;
    public static final int COLOR_INDIGO = 0xFF818CF8;
    public static final int COLOR_DOT_OFF = 0xFF475569;
    public static final int COLOR_WARNING_AMBER = 0xFFFBBF24;

    private UiTheme() {}

    public static int dp(Context ctx, float dp) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, dp, ctx.getResources().getDisplayMetrics()
        ));
    }

    public static GradientDrawable roundedBox(Context ctx, int fillColor, int strokeColor, float strokeDp, float radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setShape(GradientDrawable.RECTANGLE);
        gd.setColor(fillColor);
        gd.setCornerRadius(dp(ctx, radiusDp));
        if (strokeDp > 0f) {
            gd.setStroke(Math.max(1, dp(ctx, strokeDp)), strokeColor);
        }
        return gd;
    }

    public static GradientDrawable topRoundedSheet(Context ctx, int fillColor, int strokeColor, float radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setShape(GradientDrawable.RECTANGLE);
        gd.setColor(fillColor);
        float r = dp(ctx, radiusDp);
        gd.setCornerRadii(new float[]{r, r, r, r, 0, 0, 0, 0});
        gd.setStroke(Math.max(1, dp(ctx, 1f)), strokeColor);
        return gd;
    }

    public static GradientDrawable circleDot(int color) {
        GradientDrawable gd = new GradientDrawable();
        gd.setShape(GradientDrawable.OVAL);
        gd.setColor(color);
        return gd;
    }
}
