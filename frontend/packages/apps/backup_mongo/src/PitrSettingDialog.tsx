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

import { useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  MenuItem,
  Stack,
  Switch,
  TextField,
} from '@mui/material';
import { useSnackbar } from 'notistack';
import {
  actionErrorMessage,
  resolveExecutorHostForService,
  StandaloneHostSelector,
  useHosts,
} from '@pmm-extensions/framework';
import {
  DEFAULT_PITR_COMPRESSION,
  PITR_COMPRESSIONS,
  useSavePitrSetting,
  type PitrCompression,
  type PitrScope,
  type PitrSetting,
  type PitrSettingWrite,
} from './pitrApi';

/**
 * Build the exact ``PUT`` body: optional fields are left out when empty, since
 * the endpoint rejects keys it does not declare and treats an absent span as
 * "keep PBM's current value".
 */
export function buildPitrSettingBody(values: {
  hostname: string;
  enabled: boolean;
  oplogSpanMin: string;
  compression: PitrCompression;
  credentialsPath: string;
  scope: Pick<PitrScope, 'scope_kind' | 'scope_value'>;
}): PitrSettingWrite {
  // The edited scope is sent along so the server refuses the save, instead of
  // writing into another cluster, if the service moved since the list loaded.
  const body: PitrSettingWrite = {
    hostname: values.hostname,
    enabled: values.enabled,
    compression: values.compression,
    scope_kind: values.scope.scope_kind,
    scope_value: values.scope.scope_value,
  };
  const span = values.oplogSpanMin.trim();
  if (span !== '') {
    body.oplog_span_min = Number(span);
  }
  const credentialsPath = values.credentialsPath.trim();
  if (credentialsPath !== '') {
    body.credentials_path = credentialsPath;
  }
  return body;
}

/**
 * Word the post-save notification from the apply status the server returned: a
 * save is stored even when its apply fails, so success alone says nothing about
 * the cluster.
 */
export function savedNotice(
  label: string,
  setting: PitrSetting | null | undefined,
): { message: string; variant: 'success' | 'info' | 'warning' | 'error' } {
  const saved = `PITR setting saved for ${label}`;
  switch (setting?.apply_status) {
    case 'applied':
      return { message: `${saved} and applied to the cluster`, variant: 'success' };
    case 'applying':
      return { message: `${saved}; applying to the cluster`, variant: 'info' };
    case 'failed':
      return {
        message: `${saved}, but the apply did not complete successfully: ${setting.apply_detail ?? 'the apply failed'}`,
        variant: 'error',
      };
    default:
      return {
        message: `${saved}, but its apply status could not be confirmed`,
        variant: 'warning',
      };
  }
}

function isValidSpan(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === '') {
    return true;
  }
  const num = Number(trimmed);
  return Number.isInteger(num) && num >= 1;
}

export interface PitrSettingDialogProps {
  scope: PitrScope;
  onClose: () => void;
}

/** Edit and apply the cluster-level PITR setting of one scope. */
export function PitrSettingDialog({ scope, onClose }: PitrSettingDialogProps) {
  const { enqueueSnackbar } = useSnackbar();
  const save = useSavePitrSetting();
  const { data: hosts } = useHosts();
  const setting = scope.setting ?? null;
  const members = scope.services;

  const [serviceId, setServiceId] = useState<number>(
    setting && members.some((s) => s.id === setting.service_id)
      ? setting.service_id
      : (members[0]?.id ?? 0),
  );
  const [enabled, setEnabled] = useState<boolean>(setting?.enabled ?? false);
  const [oplogSpanMin, setOplogSpanMin] = useState<string>(
    setting?.oplog_span_min !== null && setting?.oplog_span_min !== undefined
      ? String(setting.oplog_span_min)
      : '',
  );
  const [compression, setCompression] = useState<PitrCompression>(
    (setting?.compression as PitrCompression | undefined) ?? DEFAULT_PITR_COMPRESSION,
  );
  const [hostname, setHostname] = useState<string>(setting?.hostname ?? '');
  const [hostTouched, setHostTouched] = useState<boolean>(Boolean(setting?.hostname));
  const [credentialsPath, setCredentialsPath] = useState<string>(setting?.credentials_path ?? '');

  const service = useMemo(() => members.find((s) => s.id === serviceId), [members, serviceId]);

  // Default the executor host from the chosen service's node until the user
  // picks one (or a stored setting already names one).
  useEffect(() => {
    if (hostTouched || !hosts || !service) {
      return;
    }
    const resolved = resolveExecutorHostForService(hosts, {
      name: service.name,
      node:
        service.node_name && service.node_address
          ? { name: service.node_name, address: service.node_address }
          : null,
    });
    setHostname(resolved?.id ?? '');
  }, [hosts, service, hostTouched]);

  const spanValid = isValidSpan(oplogSpanMin);
  const canSave = spanValid && hostname !== '' && serviceId !== 0 && !save.isPending;

  const handleSave = () => {
    save.mutate(
      {
        serviceId,
        body: buildPitrSettingBody({
          hostname,
          enabled,
          oplogSpanMin,
          compression,
          credentialsPath,
          scope,
        }),
      },
      {
        onSuccess: (saved) => {
          const { message, variant } = savedNotice(scope.label, saved.setting);
          enqueueSnackbar(message, { variant });
          onClose();
        },
      },
    );
  };

  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm" data-testid="pitr-setting-dialog">
      <DialogTitle>Point-in-time recovery: {scope.label}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Alert severity="info">
            This setting applies to every service listed for this cluster. Saving runs{' '}
            <code>pbm config --set pitr.*</code> on the executor host right away. It changes the
            cluster that the host&apos;s MongoDB URI connects to, so check that it is this one.
          </Alert>
          {save.isError && (
            <Alert severity="error" data-testid="pitr-save-error">
              {actionErrorMessage(save.error, 'Failed to save the PITR setting')}
            </Alert>
          )}
          <FormControlLabel
            control={
              <Switch
                checked={enabled}
                onChange={(event) => setEnabled(event.target.checked)}
                inputProps={{ 'aria-label': 'Enable PITR' }}
              />
            }
            label="Enable PITR"
          />
          <TextField
            label="Oplog span (minutes)"
            value={oplogSpanMin}
            onChange={(event) => setOplogSpanMin(event.target.value)}
            error={!spanValid}
            helperText={
              spanValid
                ? 'Optional. Leave empty to keep the current PBM value.'
                : 'Enter a whole number of 1 or more.'
            }
            inputProps={{ inputMode: 'numeric' }}
          />
          <TextField
            select
            label="Compression"
            value={compression}
            onChange={(event) => setCompression(event.target.value as PitrCompression)}
          >
            {PITR_COMPRESSIONS.map((algorithm) => (
              <MenuItem key={algorithm} value={algorithm}>
                {algorithm}
              </MenuItem>
            ))}
          </TextField>
          {members.length > 1 && (
            <TextField
              select
              label="Apply through service"
              value={serviceId}
              onChange={(event) => setServiceId(Number(event.target.value))}
              helperText="Sets the default executor host to this service's node."
            >
              {members.map((member) => (
                <MenuItem key={member.id} value={member.id}>
                  {member.name}
                </MenuItem>
              ))}
            </TextField>
          )}
          <StandaloneHostSelector
            value={hostname}
            onChange={(hostId) => {
              setHostTouched(true);
              setHostname(hostId);
            }}
          />
          <TextField
            label="Credentials path"
            value={credentialsPath}
            onChange={(event) => setCredentialsPath(event.target.value)}
            helperText="Optional path to the MongoDB URI file on the host. Defaults to $HOME/.mongodb_uri."
          />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={save.isPending}>
          Cancel
        </Button>
        <Button variant="contained" onClick={handleSave} disabled={!canSave}>
          Save and apply
        </Button>
      </DialogActions>
    </Dialog>
  );
}
