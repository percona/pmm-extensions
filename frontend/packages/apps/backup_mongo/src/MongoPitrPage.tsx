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

import { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Skeleton,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { useAuth } from '@pmm-extensions/api';
import { actionErrorMessage, ReadOnlyNotice } from '@pmm-extensions/framework';
import { PitrSettingDialog } from './PitrSettingDialog';
import { usePitrScopes, type PitrApplyStatus, type PitrScope, type PitrSetting } from './pitrApi';

const APPLY_STATUS_CHIP: Record<
  PitrApplyStatus,
  { label: string; color: 'success' | 'info' | 'error' | 'warning' }
> = {
  applied: { label: 'Applied', color: 'success' },
  applying: { label: 'Applying', color: 'info' },
  failed: { label: 'Failed', color: 'error' },
  unknown: { label: 'Unknown', color: 'warning' },
};

function SettingSummary({ setting }: { setting: PitrSetting | null | undefined }) {
  if (!setting) {
    return (
      <Box>
        <Typography variant="body2">Not managed</Typography>
        <Typography variant="caption" color="text.secondary">
          PMM Extensions leaves this cluster&apos;s PITR state unchanged until you save a setting.
        </Typography>
      </Box>
    );
  }
  const details = [
    setting.oplog_span_min !== null && setting.oplog_span_min !== undefined
      ? `oplog span ${setting.oplog_span_min} min`
      : null,
    `compression ${setting.compression}`,
    `host ${setting.hostname}`,
  ].filter(Boolean);
  return (
    <Box>
      <Typography variant="body2">{setting.enabled ? 'Enabled' : 'Disabled'}</Typography>
      <Typography variant="caption" color="text.secondary">
        {details.join(', ')}
      </Typography>
    </Box>
  );
}

function ApplyStatus({ setting }: { setting: PitrSetting | null | undefined }) {
  if (!setting) {
    return <Typography variant="body2">-</Typography>;
  }
  const chip = APPLY_STATUS_CHIP[setting.apply_status];
  return (
    <Box>
      <Chip
        size="small"
        label={chip.label}
        color={chip.color}
        data-testid={`pitr-apply-status-${setting.apply_status}`}
      />
      <Typography variant="caption" color="text.secondary" display="block">
        Saved {new Date(setting.saved_at).toLocaleString()}
      </Typography>
      {setting.apply_detail && (
        <Typography variant="caption" color="error" display="block">
          {setting.apply_detail}
        </Typography>
      )}
    </Box>
  );
}

function scopeKey(scope: PitrScope): string {
  return `${scope.scope_kind}:${scope.scope_value}`;
}

/** List every MongoDB cluster scope with its PITR setting and edit it. */
export function MongoPitrPage() {
  const { canMutate } = useAuth();
  const { data, isLoading, isError, error } = usePitrScopes();
  const [editing, setEditing] = useState<PitrScope | null>(null);
  const scopes = data?.items ?? [];

  return (
    <Box data-testid="mongo-pitr-page">
      <Typography variant="h5" sx={{ mb: 1 }}>
        Point-in-time recovery
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        PITR is one setting per MongoDB cluster. Services that share an inventory cluster label
        share one setting, and a service with no cluster label has its own. Backup runs never change
        it. If one PBM cluster shows up as several rows, its services are missing a shared cluster
        label.
      </Typography>
      {!canMutate && (
        <Box sx={{ mb: 2 }}>
          <ReadOnlyNotice action="change PITR settings" variant="inline" testId="pitr-read-only" />
        </Box>
      )}
      {isLoading && (
        <Stack spacing={1}>
          <Skeleton variant="rectangular" height={48} />
          <Skeleton variant="rectangular" height={48} />
        </Stack>
      )}
      {isError && (
        <Alert severity="error">{actionErrorMessage(error, 'Failed to load PITR settings')}</Alert>
      )}
      {!isLoading && !isError && scopes.length === 0 && (
        <Typography variant="body2">No MongoDB services in inventory.</Typography>
      )}
      {scopes.length > 0 && (
        <Table size="small" aria-label="PITR settings by cluster">
          <TableHead>
            <TableRow>
              <TableCell>Cluster</TableCell>
              <TableCell>Services</TableCell>
              <TableCell>PITR</TableCell>
              <TableCell>Last apply</TableCell>
              {canMutate && <TableCell />}
            </TableRow>
          </TableHead>
          <TableBody>
            {scopes.map((scope) => (
              <TableRow key={scopeKey(scope)} data-testid={`pitr-scope-${scopeKey(scope)}`}>
                <TableCell>
                  <Typography variant="body2">{scope.label}</Typography>
                  <Typography variant="caption" color="text.secondary">
                    {scope.scope_kind === 'cluster'
                      ? 'Cluster'
                      : 'Single service (no cluster label)'}
                  </Typography>
                </TableCell>
                <TableCell>{scope.services.map((service) => service.name).join(', ')}</TableCell>
                <TableCell>
                  <SettingSummary setting={scope.setting} />
                </TableCell>
                <TableCell>
                  <ApplyStatus setting={scope.setting} />
                </TableCell>
                {canMutate && (
                  <TableCell align="right">
                    <Button
                      size="small"
                      onClick={() => setEditing(scope)}
                      disabled={scope.setting?.apply_status === 'applying'}
                      title={
                        scope.setting?.apply_status === 'applying'
                          ? 'Wait for the running apply to finish'
                          : undefined
                      }
                    >
                      {scope.setting ? 'Edit' : 'Configure'}
                    </Button>
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {editing && canMutate && (
        <PitrSettingDialog
          key={scopeKey(editing)}
          scope={editing}
          onClose={() => setEditing(null)}
        />
      )}
    </Box>
  );
}
