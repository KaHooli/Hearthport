// Stops a second submission of slow forms (such as "Set up with Authentik"):
// a button with data-busy-label is disabled and relabelled once its form is
// submitted. Pages work the same without this script.
document.addEventListener("submit", function (event) {
  var button = event.target.querySelector("button[data-busy-label]");
  if (!button) {
    return;
  }
  if (button.dataset.busy) {
    event.preventDefault();
    return;
  }
  button.dataset.busy = "1";
  // Disable after the browser has taken the form's values.
  setTimeout(function () {
    button.disabled = true;
    button.textContent = button.dataset.busyLabel;
  }, 0);
});
