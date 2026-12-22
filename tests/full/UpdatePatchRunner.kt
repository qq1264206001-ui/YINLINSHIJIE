package app.yinqi.android

import java.io.File
import java.io.IOException
import kotlin.system.exitProcess

/** JVM 入口。和 Android 生产代码同模块编译，不在测试里重写解码器。 */
fun main(args: Array<String>) {
    val base = File(args[0])
    val patch = File(args[1])
    val output = File(args[2])
    val size = args[3].toLong()
    val budget = args[4].toInt()
    var polls = 0
    try {
        UpdatePatch.apply(base, patch, output, size) {
            ++polls
            budget < 0 || polls <= budget
        }
    } catch (e: Exception) {
        if (e !is IOException && e !is IllegalArgumentException && e !is IllegalStateException) throw e
        println("REJECTED ${e.javaClass.simpleName} $polls")
        exitProcess(3)
    }
    println("OK ${UpdatePatch.sha(output)} $polls")
}
