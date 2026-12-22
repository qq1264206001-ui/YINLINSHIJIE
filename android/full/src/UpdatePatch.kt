package app.yinqi.android

import java.io.*
import java.security.MessageDigest
import java.util.zip.GZIPInputStream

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
    fun apply(base:File, patch:File, output:File, size:Long, active:()->Boolean) {
        require(size in 1..MAX_APK && patch.length() in 1..MAX_PATCH)
        val bytes=ByteArray(128*1024)
        RandomAccessFile(base,"r").use { source ->
            DataInputStream(BufferedInputStream(GZIPInputStream(patch.inputStream().buffered()))).use { input ->
                require(input.readInt()==0x59515131)
                val count=input.readInt()
                require(count in 1..75000)
                var total=0L
                output.outputStream().buffered(128*1024).use { dest ->
                    repeat(count) {
                        val pos=input.readInt()
                        val n=input.readInt()
                        require(n>0 && total+n<=size)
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
                require(total==size && input.read()==-1)
            }
        }
    }
}
