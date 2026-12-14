package org.ramaproxy.fp

import android.app.Activity
import android.os.Bundle
import android.widget.*
import java.io.File
import java.net.URL
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()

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

        val result = TextView(this).apply { contentDescription = "receipt" }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(target)
            addView(run)
            addView(ScrollView(context).apply { addView(result) })
        })

        run.setOnClickListener {
            val url = target.text.toString()
            run.isEnabled = false
            result.text = "Running"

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
                runOnUiThread {
                    result.text = receipt
                    run.isEnabled = true
                }
            }
        }

        intent.getStringExtra("target")?.let {
            target.setText(it)
            run.performClick()
        }
    }

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }
}
