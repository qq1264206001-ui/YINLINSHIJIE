package app.yinqi.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.widget.Toast
import androidx.core.content.FileProvider
import okhttp3.*
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/** 只有原生设置的手动点击能访问更新仓库。更新与游戏 API 不共享凭据、地址或重试策略。 */
internal class AppUpdates(private val host:Activity) {
    private val lab=host.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE!=0
    private val root=if (lab) "http://127.0.0.1:41841/update/" else
        "https://raw.githubusercontent.com/qq1264206001-ui/YINLINSHIJIE/main/updates/"
    private val client by lazy {
        OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
            .cookieJar(CookieJar.NO_COOKIES).connectTimeout(15,TimeUnit.SECONDS)
            .readTimeout(40,TimeUnit.SECONDS).callTimeout(5,TimeUnit.MINUTES).build()
    }
    private val pm=host.packageManager
    private val self get()=pm.getPackageInfo(host.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
    private val folder get()=File(host.cacheDir,"verified-apk")
    private var dialog:AlertDialog?=null
    var queryIdle:((String)->Unit)?=null
    private var resumeInstall:(()->Unit)?=null
    private var nonce:String?=null
    private val cacheName=Regex("[a-f0-9]{64}\\.apk")
    init {
        // 更新完成后只回收本应用此前已核验、已安装的缓存副本。
        val code=self.longVersionCode
        val dir=folder
        val cache=host.cacheDir
        Thread({
            // 进程在合成期间被系统回收时，finally 不会执行。只处理已过期的更新临时文件。
            val stale=System.currentTimeMillis()-3_600_000L
            val owned=Regex("""(?:patch-[0-9]+[.]gz|new-[0-9]+[.]apk)""")
            cache.listFiles()?.filter { it.isFile && owned.matches(it.name) && it.lastModified()<stale }
                ?.forEach { it.delete() }
            dir.listFiles()?.filter{cacheName.matches(it.name)}?.forEach { file ->
                val pkg=runCatching {pm.getPackageArchiveInfo(file.path,0)}.getOrNull()
                if(pkg!=null && pkg.packageName==host.packageName && pkg.longVersionCode<=code) file.delete()
            }
        },"update-cache").start()
    }
    fun ready(token:String,idle:Boolean) {
        if(nonce!=token || !valid)return
        val run=resumeInstall ?: return
        nonce=null
        resumeInstall=null
        if(idle && host.hasWindowFocus())run()
        else show("请先保存游戏","请等当前回合和存档写入完成，保存 API 配置并处理草稿和弹窗，再从安卓设置继续安装。")
    }
    private fun whenIdle(action:()->Unit) {
        val key=java.util.UUID.randomUUID().toString()
        nonce=key
        resumeInstall=action
        host.window.decorView.postDelayed({if(nonce==key) queryIdle?.invoke(key)},350)
        host.window.decorView.postDelayed({if(nonce==key) ready(key,false)},12000)
    }
    @Volatile private var call:Call?=null
    @Volatile private var serial=0L
    private val valid get()=!host.isDestroyed && !host.isFinishing
    private val hex=Regex("[0-9a-f]{64}")
    private data class Version(val code:Long,val title:String,val bytes:Long,val hash:String,
        val base:String,val diff:String,val length:Long)
    private fun show(title:String,message:String,action:String?=null,next:(()->Unit)?=null) {
        dialog?.dismiss()
        if(!valid)return
        val box=AlertDialog.Builder(host).setTitle(title).setMessage(message)
        if(action!=null && next!=null)box.setPositiveButton(action){_,_->next()}
        dialog=box.setNegativeButton(if(action==null)"关闭" else "取消",null).show().also(::styleYqDialog)
    }
    private fun loading(title:String,message:String):Long {
        close()
        val id=serial
        dialog=AlertDialog.Builder(host).setTitle(title).setMessage(message)
            .setNegativeButton("取消"){_,_->if(serial==id)close()}
            .setOnCancelListener { if(serial==id)close() }.show().also(::styleYqDialog)
        return id
    }
    fun close() {
        nonce=null
        resumeInstall=null
        ++serial
        call?.cancel()
        dialog?.dismiss()
        dialog=null
    }
    private fun request(path:String,id:Long,block:(ResponseBody)->Unit) {
        val req=client.newCall(Request.Builder().url(root+path).header("Cache-Control","no-cache").build())
        call=req
        check(id==serial)
        req.execute().use { r ->
            check(r.code==200)
            block(requireNotNull(r.body))
        }
    }
    private fun ui(id:Long,block:()->Unit) {
        host.runOnUiThread {if(id==serial && valid)block()}
    }
    fun check() {
        val current=self
        val id=loading("检查更新","当前版本 "+current.versionName+"\n正在读取版本清单…")
        Thread({
            try {
                request("stable.json",id) { body ->
                    val data=body.source()
                    require(!data.request(65537))
                    val json=JSONObject(data.readUtf8())
                    require(json.getInt("format")==1 && json.getString("package")==host.packageName)
                    val latest=json.getLong("latest")
                    val steps=json.getJSONArray("steps")
                    val currentCode=current.longVersionCode
                    val start="已安装 "+current.versionName
                    if(latest<=currentCode) {
                        ui(id) {show("已是最新版本",start+"\n发布通道没有更新的版本。")}
                        return@request
                    }
                    val step=(0 until steps.length()).map { steps.getJSONObject(it) }
                        .firstOrNull{it.getLong("from")==currentCode}
                    if(step==null) {
                        ui(id) {show("需要完整安装包",start+"\n当前版本没有可用的增量包。请用同签名的新版 APK 覆盖安装，不要卸载。")}
                        return@request
                    }
                    val v=Version(step.getLong("code"),step.getString("version"),step.getLong("bytes"),
                        step.getString("sha256"),step.getString("base"),step.getString("patch"),step.getLong("length"))
                    require(v.code>currentCode && v.code<=latest && v.bytes in 1..UpdatePatch.MAX_APK &&
                        v.length in 1..UpdatePatch.MAX_PATCH && v.title.matches(Regex("[a-zA-Z0-9.-]{1,36}")) &&
                        listOf(v.hash,v.base,v.diff).all{hex.matches(it)})
                    val notes=step.optString("notes").take(380) +
                        if(v.code<latest) "\n\n这是过渡版本，安装后请再检查一次更新。" else ""
                    val amount=if(v.length<1048576) ("${(v.length+1023)/1024} KiB") else ("%.1f MiB".format(v.length/1048576.0))
                    ui(id) {
                        show("更新至 "+v.title, start+"   ·   下载 "+amount+"\n\n"+notes+
                            "\n\n请先保存进度。校验后由系统确认覆盖安装，更新期间游戏会退出。","下载更新") { download(v) }
                    }
                }
            } catch (_:Exception) {
                ui(id){show("无法检查更新","未能读取 GitHub 版本清单。请稍后重试，也可以用本机签名包覆盖安装。")}
            }
        },"check-version").start()
    }
    private fun sameSignature(a:PackageInfo,b:PackageInfo):Boolean {
        val expected=a.signingInfo?.apkContentsSigners?.toSet() ?: return false
        return expected.isNotEmpty() && expected==b.signingInfo?.apkContentsSigners?.toSet()
    }
    private fun verify(file:File,v:Version):Boolean {
        if(file.length()!=v.bytes || UpdatePatch.sha(file)!=v.hash)return false
        val candidate=pm.getPackageArchiveInfo(file.path,PackageManager.GET_SIGNING_CERTIFICATES)?:return false
        val old=self
        return candidate.packageName==old.packageName && candidate.longVersionCode==v.code &&
            candidate.versionName==v.title && v.code>old.longVersionCode && sameSignature(old,candidate) &&
            (lab || ((candidate.applicationInfo?.flags ?: return false) and ApplicationInfo.FLAG_DEBUGGABLE)==0)
    }
    private fun download(v:Version) {
        val id=loading("准备更新","正在核对已安装的版本…")
        Thread({
            var patch:File?=null
            var out:File?=null
            var error="已安装的包和增量版本不匹配，请用完整安装包覆盖更新。"
            try {
                val base=File(host.applicationInfo.sourceDir)
                check(UpdatePatch.sha(base)==v.base)
                check(serial==id)
                error="空间不足，无法生成安装包。请释放约 1.2 GB 空间后重试。"
                check(folder.isDirectory||folder.mkdirs())
                val target=File(folder,v.hash+".apk")
                if (!target.isFile || !verify(target,v)) {
                    folder.listFiles()?.filter { cacheName.matches(it.name) }?.forEach{ it.delete() }
                    check(folder.usableSpace>v.length+v.bytes*2+64*1024*1024)
                    val data=File.createTempFile("patch-",".gz",host.cacheDir)
                    patch=data
                    error="增量包下载失败或不完整，请检查网络后重试。原版可以继续使用。"
                    ui(id){dialog?.setMessage("正在从 GitHub 下载更新…")}
                    request(v.diff+".gz",id) { body ->
                        data.outputStream().buffered().use { dest ->
                            val src=body.byteStream()
                            val bytes=ByteArray(65536)
                            var total=0L
                            while(true) {
                                val n=src.read(bytes)
                                if(n<0) break
                                total+=n
                                check(total<=v.length && id==serial)
                                dest.write(bytes,0,n)
                            }
                            check(total==v.length)
                        }
                    }
                    check(UpdatePatch.sha(data)==v.diff)
                    error="新版安装包校验失败。已停止安装，请检查更新来源或使用同签名完整包。"
                    ui(id){dialog?.setMessage("正在重建安装包并核验签名…")}
                    val file=File.createTempFile("new-",".apk",host.cacheDir)
                    out=file
                    UpdatePatch.apply(base,data,file,v.bytes){id==serial}
                    check(verify(file,v) && id==serial)
                    check(file.renameTo(target))
                }
                ui(id){installPrompt(target,v)}
            } catch (_:Exception){ui(id){show("更新已停止",error)}}
            finally {patch?.delete();out?.delete()}
        },"apply-update").start()
    }
    private fun installPrompt(target:File,v:Version) {
        val allowed=pm.canRequestPackageInstalls()
        val note=if(allowed)"点击继续，按系统提示确认更新。" else "系统需要允许本应用安装更新。授权后返回，点击继续。"
        show("安装 "+v.title,"文件、版本和应用签名已核对。\n"+note,if(allowed)"继续" else "前往设置") {
            try {
                if(!pm.canRequestPackageInstalls()) {
                    host.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.parse("package:"+host.packageName)))
                    show("返回后继续","请在系统设置中允许安装后返回。","继续"){installPrompt(target,v)}
                } else {
                    whenIdle {
                        runCatching {
                            check(target.isFile && target.length()==v.bytes)
                            val uri=FileProvider.getUriForFile(host,host.packageName+".updates",target)
                            host.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri,"application/vnd.android.package-archive")
                                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
                        }.onFailure {show("无法启动安装器","请检查系统安装权限与可用空间，或手动覆盖安装。")}
                    }
                }
            }catch (_:Exception) {Toast.makeText(host,"无法启动系统安装器。请使用本机签名包手动更新。",Toast.LENGTH_LONG).show()}
        }
    }
}
