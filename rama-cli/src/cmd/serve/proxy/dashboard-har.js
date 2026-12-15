const recording = {
  busy: false,
};

document.documentElement.dataset.harDelivery = "browser-download";

let noticeTimer;

function showNotice(message, error = false) {
  const notice = document.getElementById("har-notice");
  if (!notice) return;
  clearTimeout(noticeTimer);
  notice.textContent = message;
  notice.classList.toggle("error", error);
  notice.hidden = false;
  noticeTimer = setTimeout(() => {
    notice.hidden = true;
  }, 5000);
}

function suggestedName() {
  const timestamp = new Date().toISOString().replaceAll(":", "-").replace(".", "-");
  return `rama-proxy-${timestamp}.har`;
}

async function request(path, parameters) {
  const url = new URL(path, window.location.href);
  for (const [name, value] of Object.entries(parameters)) {
    url.searchParams.set(name, value);
  }
  const response = await fetch(url, {
    method: "POST",
    credentials: "same-origin",
  });
  if (!response.ok) {
    const message = (await response.text()).trim();
    throw new Error(message || `HAR request failed (${response.status})`);
  }
  return response;
}

async function startRecording(button) {
  const fileName = suggestedName();
  await request("/api/har/start", {
    session: button.dataset.session,
    file_name: fileName,
  });
  showNotice("Recording traffic. Stop to choose a download format.");
}

document.addEventListener("click", async (event) => {
  if (!(event.target instanceof Element)) return;
  const exportLink = event.target.closest("[data-har-export]");
  if (exportLink) {
    showNotice("Preparing selected HAR download…");
    return;
  }
  const button = event.target.closest("button[data-har-action]");
  if (!button || recording.busy) return;
  event.preventDefault();
  recording.busy = true;
  button.disabled = true;
  try {
    switch (button.dataset.harAction) {
      case "start":
        await startRecording(button);
        break;
      case "stop":
        await request("/api/recordings/stop", { session: button.dataset.session });
        showNotice("Recording ready. Download before closing the proxy.");
        break;
      case "discard":
        if (window.confirm("Discard this recording for everyone using this inspector?")) {
          await request(`/api/recordings/${button.dataset.recording}/discard`, {});
          showNotice("Recording discarded.");
        }
        break;
    }
  } catch (error) {
    showNotice(error?.message || "HAR recording failed", true);
  } finally {
    recording.busy = false;
    button.disabled = false;
  }
});

// Successful attachments leave the frame untouched. Show plain-text
// conversion errors instead of hiding them in the download frame.
document.querySelector("iframe.har-download")?.addEventListener("load", (event) => {
  const message = event.target.contentDocument?.body?.textContent?.trim();
  if (message) showNotice(message, true);
});
