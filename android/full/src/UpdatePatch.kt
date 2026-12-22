package app.yinqi.android

import java.io.*
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import java.util.zip.ZipFile

/** 指令只有「从自己的已安装 APK 复制字节」和「写入新增字节」。输出只进入应用私有缓存。 */
internal object UpdatePatch {
    const val MAX_APK=1_073_741_824L
    const val MAX_PATCH=90_000_000L
    fun sha(file:File):String {
        val digest=MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { src ->
            val bytes=ByteArray(128*1024)
            while(true) {
                val n=src.read(bytes)
                if(n<0) break
                digest.update(bytes,0,n)
            }
        }
        return digest.digest().joinToString(""){"%02x".format(it)}
    }
    // YQQ2 的虚拟区按 ASCII 名称排序，只读取已安装包内的网页代码。
    // 每次只保留当前分包，限制单项大小、总解压量及跨项访问。
    private class WebParts(file:File) : Closeable {
        private val zip=ZipFile(file)
        private var loaded=-1
        private val seen=mutableSetOf<Int>()
        private var data=ByteArray(0)
        private var parts = emptyList<java.util.zip.ZipEntry>()
        fun load() {
            val path=Regex("assets/game/assets/[a-zA-Z0-9_.-]+[.](js|css)")
            parts=zip.entries().asSequence().filter {
                it.name.matches(path)
            }.sortedBy { it.name }.toList()
            require(parts.size<=512 && parts.all { it.size in 0..16_777_216L } && parts.sumOf { it.size }<=67_108_864L)
        }
        fun write(pos:Long, n:Int, out:OutputStream, active:()->Boolean) {
            var offset=pos-MAX_APK
            val i=parts.indexOfFirst { part ->
                if(offset<part.size) true else {offset-=part.size;false}
            }
            require(i>=0 && offset>=0 && offset+n<=parts[i].size)
            if(i!=loaded) {
                // 发布工具对每个目标文件只使用一个来源。禁止来回解压。
                require(seen.add(i))
                val part=parts[i]
                val block=ByteArray(part.size.toInt())
                zip.getInputStream(part).use { src ->
                    var next=0
                    while(next<block.size) {
                        check(active())
                        val count=src.read(block,next,minOf(131072,block.size-next))
                        require(count>0)
                        next+=count
                    }
                    require(src.read()==-1)
                }
                data=block
                loaded=i
            }
            check(active())
            out.write(data,offset.toInt(),n)
        }
        override fun close()=zip.close()
    }
    fun apply(base:File, patch:File, output:File, size:Long, active:()->Boolean) {
        require(size in 1..MAX_APK && patch.length() in 1..MAX_PATCH)
        val bytes=ByteArray(128*1024)
        RandomAccessFile(base,"r").use { source ->
            DataInputStream(BufferedInputStream(GZIPInputStream(patch.inputStream().buffered()))).use { input ->
                val format=input.readInt()
                require(format==0x59515131 || format==0x59515132)
                val count=input.readInt()
                require(count in 1..75000)
                var total=0L
                (if(format==0x59515132) WebParts(base) else null).use { web ->
                    web?.load()
                    output.outputStream().buffered(128*1024).use { dest ->
                        repeat(count) {
                            val pos=input.readInt()
                            val n=input.readInt()
                            require(n>0 && total+n<=size)
                            if (pos.toLong()>=MAX_APK && web!=null) {
                                web.write(pos.toLong(),n,dest,active)
                                total+=n
                                return@repeat
                            }
                            require(pos == -1 || (pos>=0 && pos.toLong()+n<=source.length()))
                            if(pos>=0 && source.filePointer!=pos.toLong()) source.seek(pos.toLong())
                            var rest=n
                            while(rest>0) {
                                check(active())
                                val amount=minOf(rest,bytes.size)
                                if(pos<0) input.readFully(bytes,0,amount) else source.readFully(bytes,0,amount)
                                dest.write(bytes,0,amount)
                                rest-=amount
                            }
                            total+=n
                        }
                    }
                }
                require(total==size && input.read()==-1)
            }
        }
    }
}
