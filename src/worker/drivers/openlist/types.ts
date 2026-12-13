export type OpenListDownloadMode = 'redirect' | 'proxy';

export interface OpenListMountConfig extends Record<string, unknown> {
  endpoint: string;
  rootPath?: string;
  downloadMode: OpenListDownloadMode;
}

export interface OpenListProviderCredentials {
  username?: string;
  password?: string;
  token?: string;
  metaPassword?: string;
}

export interface OpenListEnvelope<T> {
  code: number;
  message: string;
  data: T;
}

export interface OpenListObj {
  name: string;
  size: number;
  is_dir: boolean;
  modified?: string;
  created?: string;
  sign?: string;
  thumb?: string;
  type?: number;
  hashinfo?: string;
}

export interface OpenListFsListData {
  content: OpenListObj[] | null;
  total: number;
  readme?: string;
  write?: boolean;
  provider?: string;
}

export interface OpenListFsGetData extends OpenListObj {
  raw_url?: string;
  readme?: string;
  provider?: string;
}

export interface OpenListLoginData {
  token: string;
}
