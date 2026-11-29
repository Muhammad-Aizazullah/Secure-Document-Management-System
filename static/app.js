document.addEventListener("DOMContentLoaded", function () {
  var side = document.getElementById("sidebar");
  var toggle = document.querySelector("[data-nav-toggle]");
  if (side && toggle) {
    toggle.addEventListener("click", function () {
      var open = side.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }
  document.addEventListener("click", function (e) {
    document.querySelectorAll("details.menu[open]").forEach(function (d) {
      if (!d.contains(e.target)) d.removeAttribute("open");
    });
    if (side && side.classList.contains("open") && !side.contains(e.target) && !(toggle && toggle.contains(e.target))) {
      side.classList.remove("open");
    }
  });
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) {
      if (!window.confirm(f.dataset.confirm)) e.preventDefault();
    });
  });
  document.querySelectorAll("input[type=file]").forEach(function (input) {
    input.addEventListener("change", function () {
      var file = input.files[0];
      var max = Number(input.dataset.max || 0);
      if (file && max && file.size > max) {
        window.alert("File must be 5 MB or smaller.");
        input.value = "";
        file = null;
      }
      var target = input.dataset.nameTarget && document.getElementById(input.dataset.nameTarget);
      if (target) target.textContent = file ? file.name : "No file selected";
      if (file && input.form && input.form.hasAttribute("data-autosubmit")) input.form.submit();
    });
  });
});