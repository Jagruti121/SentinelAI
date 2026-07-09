import axios from "axios";

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL || "http://localhost:8001";
const API = `${BACKEND_URL}/api`;

const api = axios.create({ baseURL: API });

export const fetchScans = () => api.get("/scans").then(r => r.data);
export const fetchScan  = (id) => api.get(`/scans/${id}`).then(r => r.data);
export const fetchStats = (id) => api.get(`/scans/${id}/stats`).then(r => r.data);
export const fetchFiles = (id) => api.get(`/scans/${id}/files`).then(r => r.data);
export const fetchFile  = (id, path, patched = false) =>
  api.get(`/scans/${id}/file`, { params: { path, patched } }).then(r => r.data);

export const uploadZip = (file, name) => {
  const fd = new FormData();
  fd.append("file", file);
  if (name) fd.append("name", name);
  return api.post("/scans/upload", fd).then(r => r.data);
};

export const cloneGithub = (url, name) =>
  api.post("/scans/github", { url, name }).then(r => r.data);

export const analyzeScan = (id) => api.post(`/scans/${id}/analyze`).then(r => r.data);
export const fixScan     = (id) => api.post(`/scans/${id}/fix`).then(r => r.data);
export const deleteScan  = (id) => api.delete(`/scans/${id}`).then(r => r.data);

export const downloadUrl = (id) => `${API}/scans/${id}/download`;

export default api;
