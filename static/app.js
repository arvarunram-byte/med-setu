'use strict';

const ownerCard = document.querySelector('#owner-card');
const ownerForm = document.querySelector('#owner-form');
const ownerPasswordInput = document.querySelector('#owner-password');
const ownerButton = document.querySelector('#owner-button');
const ownerStatus = document.querySelector('#owner-status');
const managementContent = document.querySelector('#management-content');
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
const shareDialog = document.querySelector('#share-dialog');
const shareUrlInput = document.querySelector('#share-url');
const shareStatus = document.querySelector('#share-status');
const copyShareButton = document.querySelector('#copy-share');
const closeShareButton = document.querySelector('#close-share');
const pdfNames = new Map();
let activePdfId = null;
let publicMode = false;
let ownerPassword = sessionStorage.getItem('pdfVaultOwnerPassword') || '';

async function api(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.method && options.method !== 'GET') {
    headers.set('X-Local-Pdf-App', '1');
  }
  if (ownerPassword) {
    headers.set('X-Owner-Password', encodeURIComponent(ownerPassword));
  }
  const response = await fetch(url, { ...options, headers });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return payload;
}

function setStatus(element, message, isError = false) {
  element.textContent = message;
  element.classList.toggle('error', isError);
}

function showManagement() {
  managementContent.hidden = false;
  ownerCard.hidden = true;
}

function showOwnerAccess(message = '') {
  managementContent.hidden = true;
  ownerCard.hidden = false;
  setStatus(ownerStatus, message, Boolean(message));
}

function handleAuthError(error) {
  if (publicMode && error.status === 403) {
    ownerPassword = '';
    sessionStorage.removeItem('pdfVaultOwnerPassword');
    showOwnerAccess('Owner password required');
    return true;
  }
  return false;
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
    const actions = document.createElement('div');
    const openButton = document.createElement('button');
    const shareButton = document.createElement('button');
    name.textContent = pdf.name;
    meta.textContent = pdf.opened ? 'Password required on next local open' : 'First local open is free';
    openButton.type = 'button';
    openButton.textContent = 'Open';
    openButton.addEventListener('click', () => openPdf(pdf.id));
    shareButton.type = 'button';
    shareButton.textContent = 'Share';
    shareButton.addEventListener('click', () => createShareLink(pdf.id));
    actions.className = 'pdf-actions';
    actions.append(openButton, shareButton);
    details.append(name, meta);
    item.append(details, actions);
    pdfList.append(item);
  }
}

async function loadPdfs() {
  try {
    const payload = await api('/api/pdfs');
    renderPdfs(payload.pdfs);
    setStatus(listStatus, '');
  } catch (error) {
    if (!handleAuthError(error)) {
      setStatus(listStatus, error.message, true);
    }
  }
}

async function loadConfig() {
  try {
    const payload = await api('/api/config');
    publicMode = payload.public_mode;
    if (!publicMode || ownerPassword) {
      showManagement();
      await loadPdfs();
    } else {
      showOwnerAccess();
    }
  } catch (error) {
    showOwnerAccess(error.message);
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
    if (!handleAuthError(error)) {
      setStatus(listStatus, error.message, true);
    }
  }
}

async function createShareLink(pdfId) {
  try {
    const result = await api(`/api/pdfs/${pdfId}/share`, { method: 'POST' });
    shareUrlInput.value = result.url;
    setStatus(shareStatus, '');
    shareDialog.showModal();
    shareUrlInput.select();
  } catch (error) {
    if (!handleAuthError(error)) {
      setStatus(listStatus, error.message, true);
    }
  }
}

ownerForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  ownerButton.disabled = true;
  ownerPassword = ownerPasswordInput.value;
  try {
    const payload = await api('/api/pdfs');
    sessionStorage.setItem('pdfVaultOwnerPassword', ownerPassword);
    showManagement();
    renderPdfs(payload.pdfs);
    ownerForm.reset();
    setStatus(ownerStatus, '');
  } catch (error) {
    ownerPassword = '';
    showOwnerAccess(error.message);
  } finally {
    ownerButton.disabled = false;
  }
});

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
    setStatus(uploadStatus, 'PDF uploaded. You can now open it or create a share link.');
    await loadPdfs();
  } catch (error) {
    if (!handleAuthError(error)) {
      setStatus(uploadStatus, error.message, true);
    }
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
    if (!handleAuthError(error)) {
      setStatus(unlockStatus, error.message, true);
    }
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
closeShareButton.addEventListener('click', () => shareDialog.close());
copyShareButton.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(shareUrlInput.value);
    setStatus(shareStatus, 'Link copied');
  } catch {
    shareUrlInput.focus();
    shareUrlInput.select();
    setStatus(shareStatus, 'The link is selected; copy it manually.');
  }
});

loadConfig();
