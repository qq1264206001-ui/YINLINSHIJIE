package app.yinqi.android

import android.app.AlertDialog
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.TextView

internal fun Context.dp(value: Int) = (resources.displayMetrics.density * value + .5f).toInt()
internal fun yqCard(c: Context, color: String = "#0E2031", stroke: String = "#24495A", radius: Int = 14) =
    GradientDrawable().apply {
        setColor(Color.parseColor(color))
        setStroke(c.dp(1), Color.parseColor(stroke))
        cornerRadius = c.dp(radius).toFloat()
    }

/** 在 show 之后调用，保留 Android 原有对话框的焦点、无障碍顺序和返回行为。 */
fun styleYqDialog(dialog: AlertDialog) {
    val w = dialog.window ?: return
    val c = dialog.context
    w.setBackgroundDrawable(yqCard(c, "#0A1828", "#265868", 21))
    w.setDimAmount(.66f)
    val width = c.resources.displayMetrics.widthPixels
    w.setLayout(minOf(c.dp(490),width-c.dp(if(width < c.dp(380)) 20 else 32)), ViewGroup.LayoutParams.WRAP_CONTENT)
    dialog.findViewById<TextView>(android.R.id.message)?.apply {
        setTextColor(Color.parseColor("#C2D5E9"))
        textSize=15f
        setLineSpacing(0f,1.24f)
    }
    fun tone(v:View) {
        if (v is TextView && v.id != View.NO_ID &&
            runCatching { c.resources.getResourceEntryName(v.id) }.getOrNull()=="alertTitle") {
            v.setTextColor(Color.parseColor("#EAF5FD"))
            v.textSize=20f
        }
        if(v is ViewGroup) for(i in 0 until v.childCount) tone(v.getChildAt(i))
    }
    tone(w.decorView)
    fun action(button: Button?, primary:Boolean) {
        if(button==null)return
        button.minHeight=c.dp(48)
        button.isAllCaps=false
        button.textSize=15f
        button.setTextColor(Color.parseColor(if(primary) "#7EEAD9" else "#AEC6DF"))
    }
    action(dialog.getButton(AlertDialog.BUTTON_POSITIVE),true)
    action(dialog.getButton(AlertDialog.BUTTON_NEGATIVE),false)
    action(dialog.getButton(AlertDialog.BUTTON_NEUTRAL),false)
}
