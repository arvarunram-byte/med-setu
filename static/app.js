'use strict';

const uploadForm = document.querySelector('#upload-form');
const fileInput = document.querySelector('#pdf-file');
const passwordInput = document.querySelector('#pdf-password');
const uploadButton = document.querySelector('#upload-button');
const uploadStatus = document.querySelector('#upload-status');
const listStatus = document.querySelector('#list-status');
const pdfList = document.querySelector('#pdf-list');
const emptyState = document.querySelector('#empty-state');
const viewerSection = document.querySelector('#viewer-section');
const viewerTitle = document.querySelector('#viewer-title');
const viewerIframe = document.querySelector('#pdf-viewer');
const closeViewerButton = document.querySelector('#close-viewer');
const passwordDialog = document.querySelector('#password-dialog');
const unlockForm = document.querySelector('#unlock-form');
const unlockPassword = document.querySelector('#unlock-password');
const unlockStatus = document.querySelector('#unlock-status');
const unlockButton = document.querySelector('#unlock-button');
const cancelUnlockButton = document.querySelector('#cancel-unlock');
const pdfNames = new Map();
let activePdfId = null;

async function api(url, options = {}) {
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

function setStatus(element, message, isError = false) {
  element.textContent = message;
  element.classList.toggle('error', isError);
}

function renderPdfs(pdfs) {
  pdfList.replaceChildren();
  pdfNames.clear();
  emptyState.hidden = pdfs.length > 0;
  for (const pdf of pdfs) {
    pdfNames.set(pdf.id, pdf.name);
    const item = document.createElement('li');
    const details = document.createElement('div');
    const name = document.createElement('strong');
    const meta = document.createElement('small');
    const openButton = document.createElement('button');
    name.textContent = pdf.name;
    meta.textContent = pdf.opened ? 'Password required on next open' : 'First open is free';
    openButton.type = 'button';
    openButton.textContent = 'Open';
    openButton.addEventListener('click', () => openPdf(pdf.id));
    details.append(name, meta);
    item.append(details, openButton);
    pdfList.append(item);
  }
}

async function loadPdfs() {
  try {
    const payload = await api('/api/pdfs');
    renderPdfs(payload.pdfs);
    setStatus(listStatus, '');
  } catch (error) {
    setStatus(listStatus, error.message, true);
  }
}

function showViewer(pdfId, contentUrl) {
  viewerTitle.textContent = pdfNames.get(pdfId) || 'PDF';
  viewerIframe.src = contentUrl;
  viewerSection.hidden = false;
  viewerSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function openPdf(pdfId) {
  try {
    const result = await api(`/api/pdfs/${pdfId}/open`, { method: 'POST' });
    if (result.requires_password) {
      activePdfId = pdfId;
      unlockForm.reset();
      setStatus(unlockStatus, '');
      passwordDialog.showModal();
      unlockPassword.focus();
    } else {
      showViewer(pdfId, result.content_url);
    }
  } catch (error) {
    setStatus(listStatus, error.message, true);
  }
}

uploadForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const file = fileInput.files[0];
  if (!file) {
    return;
  }
  uploadButton.disabled = true;
  setStatus(uploadStatus, 'Uploading…');
  try {
    await api(`/api/pdfs?name=${encodeURIComponent(file.name)}`, {
      method: 'POST',
      headers: { 'X-Pdf-Password': encodeURIComponent(passwordInput.value) },
      body: file
    });
    uploadForm.reset();
    setStatus(uploadStatus, 'PDF uploaded. Its first open is free.');
    await loadPdfs();
  } catch (error) {
    setStatus(uploadStatus, error.message, true);
  } finally {
    uploadButton.disabled = false;
  }
});

unlockForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!activePdfId) {
    return;
  }
  const pdfId = activePdfId;
  unlockButton.disabled = true;
  setStatus(unlockStatus, '');
  try {
    const result = await api(`/api/pdfs/${pdfId}/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: unlockPassword.value })
    });
    passwordDialog.close();
    showViewer(pdfId, result.content_url);
  } catch (error) {
    setStatus(unlockStatus, error.message, true);
  } finally {
    unlockButton.disabled = false;
  }
});

cancelUnlockButton.addEventListener('click', () => passwordDialog.close());
passwordDialog.addEventListener('close', () => {
  activePdfId = null;
  unlockForm.reset();
});
closeViewerButton.addEventListener('click', () => {
  viewerIframe.src = 'about:blank';
  viewerSection.hidden = true;
});

loadPdfs();
