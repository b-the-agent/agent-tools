const $ = (id) => document.getElementById(id);
const codeFromUrl = new URLSearchParams(location.search).get("user_code") ?? "";
history.replaceState(null, "", location.pathname);
$("user-code").value = codeFromUrl.slice(0, 32);
let activeCode = "";

function message(text, kind = "info") {
  $("status").textContent = text;
  $("status").dataset.kind = kind;
}
async function api(path, body, method = body === undefined ? "GET" : "POST") {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    redirect: "error",
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) throw new Error(String(response.status));
  return response.json();
}
async function busy(form, action) {
  const buttons = [...form.querySelectorAll("button")];
  buttons.forEach((button) => {
    button.disabled = true;
  });
  form.setAttribute("aria-busy", "true");
  try {
    await action();
  } finally {
    form.removeAttribute("aria-busy");
    buttons.forEach((button) => {
      button.disabled = false;
    });
    $("approve").disabled = !$("confirm-code").checked;
  }
}
async function review() {
  const code = $("user-code").value.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$/.test(code)) {
    message("Enter the eight-character code shown by files login.", "error");
    return;
  }
  try {
    const request = await api(
      `/api/auth/device?user_code=${encodeURIComponent(code)}`,
    );
    if (
      request.client_id !== "agent-tools-files" ||
      request.status !== "pending"
    )
      throw new Error("Invalid request");
    activeCode = code;
    $("display-code").textContent = `${code.slice(0, 4)}-${code.slice(4)}`;
    $("heading").textContent = "Connect your device";
    $("intro").textContent = "Review the access you’re giving this CLI.";
    $("code-form").hidden = true;
    $("approval").hidden = false;
    $("sessions").hidden = true;
    $("confirm-code").checked = false;
    $("approve").disabled = true;
    message("");
    $("confirm-code").focus();
  } catch {
    message(
      "That code is unavailable or expired. Run files login again and enter the new code.",
      "error",
    );
  }
}
async function sessions() {
  const { devices } = await api("/api/devices");
  $("session-list").replaceChildren();
  for (const device of devices) {
    const item = document.createElement("li");
    const detail = document.createElement("div");
    detail.className = "session-detail";
    const title = document.createElement("p");
    title.textContent = device.current ? "This browser" : "Authorized device";
    const date = document.createElement("p");
    date.className = "hint";
    date.textContent = `Signed in ${new Date(device.createdAt).toLocaleString()}. Expires ${new Date(device.expiresAt).toLocaleDateString()}.`;
    detail.append(title, date);
    item.append(detail);
    if (!device.current) {
      const revoke = document.createElement("button");
      revoke.type = "button";
      revoke.className = "secondary";
      revoke.textContent = "Revoke";
      revoke.setAttribute(
        "aria-label",
        `Revoke device signed in ${new Date(device.createdAt).toLocaleString()}`,
      );
      revoke.addEventListener("click", async () => {
        revoke.disabled = true;
        try {
          await api(
            `/api/devices/${encodeURIComponent(device.id)}`,
            undefined,
            "DELETE",
          );
          await sessions();
          message("Session revoked.", "success");
        } catch {
          message("Could not revoke this session. Try again.", "error");
          revoke.disabled = false;
        }
      });
      item.append(revoke);
    }
    $("session-list").append(item);
  }
  $("sessions").hidden = false;
}
async function initialize() {
  try {
    const session = await api("/api/auth/get-session");
    $("login-form").hidden = !!session;
    $("signed-in").hidden = !session;
    if (!session) {
      message("");
      return;
    }
    $("heading").textContent = "Connect a device";
    $("intro").textContent =
      "Authorize your Mac, Linux machine, or agent to transfer files.";
    message("");
    if ($("user-code").value) await review();
    else await sessions();
  } catch {
    message("Could not reach Files. Refresh to try again.", "error");
  }
}
$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await busy($("login-form"), async () => {
    try {
      await api("/api/auth/sign-in/email", {
        email: $("email").value,
        password: $("password").value,
      });
      $("password").value = "";
      await initialize();
    } catch (error) {
      message(
        error.message === "429"
          ? "Too many attempts. Wait a minute before trying again."
          : "Could not sign in. Check your email and password, then try again.",
        "error",
      );
    }
  });
});
$("code-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await busy($("code-form"), review);
});
$("confirm-code").addEventListener("change", () => {
  $("approve").disabled = !$("confirm-code").checked;
});
for (const action of ["approve", "deny"]) {
  $(action).addEventListener("click", async () => {
    if (action === "approve" && !$("confirm-code").checked) return;
    await busy($("approval"), async () => {
      try {
        await api(`/api/auth/device/${action}`, { userCode: activeCode });
        activeCode = "";
        $("approval").hidden = true;
        $("code-form").hidden = true;
        $("heading").textContent =
          action === "approve" ? "Device approved" : "Request denied";
        $("intro").textContent =
          action === "approve"
            ? "Return to your terminal to finish signing in."
            : "This request cannot connect a device to your account.";
        message(
          action === "approve"
            ? "You can close this page. Revoke the session at any time from Files."
            : "If this was your device, run files login to start again.",
          "success",
        );
      } catch {
        message(
          "Could not save your decision. The code may have expired or already been used. Start a new CLI login.",
          "error",
        );
      }
    });
  });
}
$("sign-out").addEventListener("click", async () => {
  $("sign-out").disabled = true;
  try {
    await api("/api/auth/sign-out", {});
    location.assign("/");
  } catch {
    message("Could not sign out. Try again.", "error");
    $("sign-out").disabled = false;
  }
});
void initialize();
