const resetForm = document.querySelector('[data-reset-form]');

if (resetForm && !resetForm.elements.token.value) {
  const invalidMessage = document.querySelector('[data-reset-invalid]');

  const showResetLink = () => {
    const token = window.location.hash.slice(1);
    const valid = /^[A-Za-z0-9_-]{43}$/.test(token);
    resetForm.elements.token.value = valid ? token : '';
    resetForm.hidden = !valid;
    invalidMessage.hidden = valid;
  };

  showResetLink();
  window.addEventListener('hashchange', showResetLink);
}
