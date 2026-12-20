'use strict';

const shareId = window.location.pathname.match(/^\/s\/([a-f0-9]+)$/)?.[1] || null;
const shareStatus = document.querySelector('#share-status');
const sharePasswordCard = document.querySelector('#share-password-card');
const shareUnlockForm = document.querySelector('#share-unlock-form');
const shareUnlockPassword = document.querySelector('#share-unlock-password');
const shareUnlockStatus = document.querySelector('#share-unlock-status');
const shareUnlockButton = document.querySelector('#share-unlock-button');
const shareViewerSection = document.querySelector('#share-viewer-section');
const pdfViewer = document.querySelector('#pdf-viewer');

function setStatus(element, message, isError = false) {
  element.textContent = message;
  element.classList.toggle('error', isError);
}

async function shareApi(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.method && options.method !== 'GET') {
    headers.set('X-Local-Pdf-App', '1');
  }
  const response = await fetch(url, { ...options, headers });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error || `Request failed (${response.status})`);
  }
  return payload;
}

function showViewer(contentUrl) {
  pdfViewer.src = contentUrl;
  shareViewerSection.hidden = false;
  sharePasswordCard.hidden = true;
  setStatus(shareStatus, '');
}

async function openSharedPdf() {
  if (!shareId) {
    setStatus(shareStatus, 'Invalid share link.', true);
    return;
  }
  try {
    const result = await shareApi(`/api/share/${shareId}/open`, { method: 'POST' });
    if (result.requires_password) {
      sharePasswordCard.hidden = false;
      shareUnlockPassword.focus();
    } else {
      showViewer(result.content_url);
    }
  } catch (error) {
    setStatus(shareStatus, error.message, true);
  }
}

shareUnlockForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!shareId) {
    return;
  }
  shareUnlockButton.disabled = true;
  setStatus(shareUnlockStatus, '');
  try {
    const result = await shareApi(`/api/share/${shareId}/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: shareUnlockPassword.value })
    });
    shareUnlockForm.reset();
    showViewer(result.content_url);
  } catch (error) {
    setStatus(shareUnlockStatus, error.message, true);
  } finally {
    shareUnlockButton.disabled = false;
  }
});

openSharedPdf();
