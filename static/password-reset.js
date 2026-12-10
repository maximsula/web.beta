const resetForm = document.querySelector('[data-reset-form]');

if (resetForm && !resetForm.elements.token.value) {
  const token = window.location.hash.slice(1);
  if (/^[A-Za-z0-9_-]{43}$/.test(token)) {
    resetForm.elements.token.value = token;
    resetForm.hidden = false;
  } else {
    document.querySelector('[data-reset-invalid]').hidden = false;
  }
}
