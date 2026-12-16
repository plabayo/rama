package org.ramaproxy.fp

import android.app.Activity
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.*
import java.io.File
import java.net.URL
import java.util.concurrent.Executors

class MainActivity : Activity() {
    // A journey outlives the activity that started it: a recreated one shows its state.
    private companion object {
        val worker = Executors.newSingleThreadExecutor()
        var launched = false
        var status = ""
        var shown: MainActivity? = null
    }

    private var show: (String) -> Unit = {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val target = EditText(this).apply {
            hint = "Collector URL"
            contentDescription = "target"
            setSingleLine()
        }

        val run = Button(this).apply {
            text = "Run Android, OkHttp and Cronet"
            contentDescription = "run"
        }

        val result = TextView(this).apply {
            contentDescription = "receipt"
            text = status
        }
        run.isEnabled = status != "Running"
        show = {
            result.text = it
            run.isEnabled = it != "Running"
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(target)
            addView(run)
            addView(ScrollView(context).apply { addView(result) })
        })

        run.setOnClickListener {
            val url = target.text.toString()
            status = "Running"
            show(status)

            worker.execute {
                val receipt = runCatching {
                    collect(
                        applicationContext, URL(url),
                        intent.getIntExtra("proxyPort", 0),
                        intent.getBooleanExtra("quic", false),
                    )
                }.getOrElse { error ->
                    android.util.Log.e("RamaFP", "Probe failed", error)
                    "Failed"
                }

                // Publish atomically for adb readers polling during the run.
                val tmp = File(filesDir, "pending")
                tmp.writeText(receipt)
                tmp.renameTo(File(filesDir, "receipt.json"))
                Handler(Looper.getMainLooper()).post {
                    status = receipt
                    shown?.show?.invoke(receipt)
                }
            }
        }

        // A recreated activity gets the launch intent again: the journey it started still
        // publishes its receipt, and a second one would open connections of its own.
        // A restored process has no journey left, so it starts one.
        if (savedInstanceState == null || !launched) {
            launched = true
            intent.getStringExtra("target")?.let {
                target.setText(it)
                run.performClick()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        shown = this
        show(status)
    }

    override fun onDestroy() {
        if (shown === this) shown = null
        super.onDestroy()
    }
}
