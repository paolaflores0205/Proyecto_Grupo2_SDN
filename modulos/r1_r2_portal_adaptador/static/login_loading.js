(function () {
  var form = document.getElementById("login-form");
  var btn = document.getElementById("login-submit");
  if (!form || !btn) return;
  var label = btn.querySelector(".btn-label");
  var defaultText = label ? label.textContent : "Ingresar al Campus Virtual";

  function resetButton() {
    btn.disabled = false;
    btn.classList.remove("is-loading");
    btn.removeAttribute("aria-busy");
    if (label) label.textContent = defaultText;
  }

  form.addEventListener("submit", function () {
    if (btn.classList.contains("is-loading")) return;
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.setAttribute("aria-busy", "true");
    if (label) label.textContent = "Validando credenciales...";
  });

  window.addEventListener("pageshow", function (ev) {
    if (ev.persisted) resetButton();
  });
})();
