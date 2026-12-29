/**
 * Copyright (C) 2026 Percona LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiClient, type ExtensionsComponents } from '@pmm-extensions/api';

type Schemas = ExtensionsComponents['schemas'];

export type PitrScope = Schemas['backup_mongo__PitrScopeResponse'];
export type PitrScopeList = Schemas['backup_mongo__PitrScopeListResponse'];
export type PitrScopeService = Schemas['backup_mongo__PitrScopeService'];
export type PitrSetting = Schemas['backup_mongo__PitrSettingResponse'];
export type PitrSettingWrite = Schemas['backup_mongo__PitrSettingWrite'];
export type PitrApplyStatus = Schemas['backup_mongo__PitrApplyStatus'];
export type PitrCompression = Schemas['backup_mongo__CompressionAlgorithm'];

export const PITR_COMPRESSIONS: readonly PitrCompression[] = [
  'gzip',
  'snappy',
  'lz4',
  's2',
  'pgzip',
  'zstd',
];
export const DEFAULT_PITR_COMPRESSION: PitrCompression = 's2';

const PITR_BASE = '/apps/backup_mongo/pitr';
export const PITR_SCOPES_QUERY_KEY = ['backup_mongo', 'pitr', 'scopes'] as const;

/** Poll cadence (ms) while any scope's latest apply is still running. */
export const PITR_APPLYING_POLL_INTERVAL_MS = 5000;

export function hasApplyingScope(scopes: readonly PitrScope[] | undefined): boolean {
  return (scopes ?? []).some((scope) => scope.setting?.apply_status === 'applying');
}

/** List every MongoDB PITR scope, polling while an apply is in flight. */
export function usePitrScopes() {
  return useQuery<PitrScopeList>({
    queryKey: PITR_SCOPES_QUERY_KEY,
    queryFn: async () => {
      const { data } = await apiClient.get<PitrScopeList>(`${PITR_BASE}/scopes`);
      return data;
    },
    refetchInterval: (query) =>
      hasApplyingScope(query.state.data?.items) ? PITR_APPLYING_POLL_INTERVAL_MS : false,
  });
}

export interface SavePitrSettingVars {
  serviceId: number;
  body: PitrSettingWrite;
}

/** Save a scope's PITR setting through one of its member services. */
export function useSavePitrSetting() {
  const queryClient = useQueryClient();
  return useMutation<PitrScope, Error, SavePitrSettingVars>({
    mutationFn: async ({ serviceId, body }) => {
      const { data } = await apiClient.put<PitrScope>(
        `${PITR_BASE}/services/${encodeURIComponent(String(serviceId))}`,
        body,
      );
      return data;
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: PITR_SCOPES_QUERY_KEY });
    },
  });
}
