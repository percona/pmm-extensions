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

import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { SnackbarProvider } from 'notistack';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { apiMock, authMock } = vi.hoisted(() => ({
  apiMock: { get: vi.fn(), put: vi.fn() },
  authMock: { canMutate: true },
}));

vi.mock('@pmm-extensions/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@pmm-extensions/api')>()),
  apiClient: apiMock,
  useAuth: () => ({ isAdmin: authMock.canMutate, canMutate: authMock.canMutate }),
}));

vi.mock('@pmm-extensions/framework', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@pmm-extensions/framework')>()),
  useHosts: () => ({
    data: [
      { id: 'rs0-a-node', name: 'rs0-a-node', address: '10.0.0.1' },
      { id: 'rs0-b-node', name: 'rs0-b-node', address: '10.0.0.2' },
    ],
  }),
  StandaloneHostSelector: ({
    value,
    onChange,
  }: {
    value: string;
    onChange: (hostId: string) => void;
  }) => (
    <input aria-label="Execution Host" value={value} onChange={(e) => onChange(e.target.value)} />
  ),
}));

import { MongoPitrPage } from './MongoPitrPage';
import { buildPitrSettingBody, PitrSettingDialog, savedNotice } from './PitrSettingDialog';
import type { PitrScope, PitrSetting } from './pitrApi';

const CLUSTER_SETTING: PitrSetting = {
  enabled: true,
  oplog_span_min: 10,
  compression: 's2',
  service_id: 2,
  hostname: 'rs0-b-node',
  credentials_path: null,
  saved_at: '2026-12-16T12:00:00Z',
  apply_status: 'failed',
  apply_task_name: 'mongodb-pitr-cluster-abc',
  apply_task_history_id: 9,
  apply_detail: 'The apply run ended failed; see its logs for PBM\u2019s error.',
};

const CLUSTER_SCOPE: PitrScope = {
  scope_kind: 'cluster',
  scope_value: 'prod-rs0',
  label: 'prod-rs0',
  services: [
    { id: 1, name: 'rs0-a', node_name: 'rs0-a-node', node_address: '10.0.0.1' },
    { id: 2, name: 'rs0-b', node_name: 'rs0-b-node', node_address: '10.0.0.2' },
  ],
  setting: CLUSTER_SETTING,
};

const LONE_SCOPE: PitrScope = {
  scope_kind: 'service',
  scope_value: '3',
  label: 'lone',
  services: [{ id: 3, name: 'lone', node_name: 'rs0-a-node', node_address: '10.0.0.1' }],
  setting: null,
};

function renderWithProviders(ui: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <SnackbarProvider>{ui}</SnackbarProvider>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  apiMock.get.mockReset();
  apiMock.put.mockReset();
  authMock.canMutate = true;
  apiMock.get.mockResolvedValue({ data: { items: [LONE_SCOPE, CLUSTER_SCOPE] } });
});

describe('MongoPitrPage', () => {
  it('lists every scope with its member services', async () => {
    renderWithProviders(<MongoPitrPage />);

    const cluster = await screen.findByTestId('pitr-scope-cluster:prod-rs0');
    expect(within(cluster).getByText('rs0-a, rs0-b')).toBeInTheDocument();
    expect(within(cluster).getByText('Cluster')).toBeInTheDocument();
    expect(apiMock.get).toHaveBeenCalledWith('/apps/backup_mongo/pitr/scopes');
  });

  it('never shows a failed apply as applied', async () => {
    renderWithProviders(<MongoPitrPage />);

    const cluster = await screen.findByTestId('pitr-scope-cluster:prod-rs0');
    expect(within(cluster).getByTestId('pitr-apply-status-failed')).toHaveTextContent('Failed');
    expect(within(cluster).queryByText('Applied')).not.toBeInTheDocument();
    expect(within(cluster).getByText(/see its logs/)).toBeInTheDocument();
  });

  it('marks a scope with no stored setting as not managed', async () => {
    renderWithProviders(<MongoPitrPage />);

    const lone = await screen.findByTestId('pitr-scope-service:3');
    expect(within(lone).getByText('Not managed')).toBeInTheDocument();
    expect(within(lone).getByText('Single service (no cluster label)')).toBeInTheDocument();
  });

  it('hides the edit actions from a read-only session', async () => {
    authMock.canMutate = false;
    renderWithProviders(<MongoPitrPage />);

    await screen.findByTestId('pitr-scope-cluster:prod-rs0');
    expect(screen.queryByRole('button', { name: /edit|configure/i })).not.toBeInTheDocument();
    expect(screen.getByTestId('pitr-read-only')).toBeInTheDocument();
  });

  it('blocks editing a scope while its apply is still running', async () => {
    apiMock.get.mockResolvedValue({
      data: {
        items: [
          {
            ...CLUSTER_SCOPE,
            setting: { ...CLUSTER_SETTING, apply_status: 'applying', apply_detail: null },
          },
        ],
      },
    });
    renderWithProviders(<MongoPitrPage />);

    const cluster = await screen.findByTestId('pitr-scope-cluster:prod-rs0');
    expect(within(cluster).getByRole('button', { name: 'Edit' })).toBeDisabled();
  });

  it('shows the empty state when inventory has no MongoDB service', async () => {
    apiMock.get.mockResolvedValue({ data: { items: [] } });
    renderWithProviders(<MongoPitrPage />);

    expect(await screen.findByText('No MongoDB services in inventory.')).toBeInTheDocument();
  });
});

describe('PitrSettingDialog', () => {
  it('saves the stored values through the stored service with no extra keys', async () => {
    apiMock.put.mockResolvedValue({ data: CLUSTER_SCOPE });
    const onClose = vi.fn();
    renderWithProviders(<PitrSettingDialog scope={CLUSTER_SCOPE} onClose={onClose} />);

    fireEvent.click(screen.getByRole('button', { name: 'Save and apply' }));

    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(apiMock.put).toHaveBeenCalledWith('/apps/backup_mongo/pitr/services/2', {
      hostname: 'rs0-b-node',
      enabled: true,
      compression: 's2',
      oplog_span_min: 10,
      scope_kind: 'cluster',
      scope_value: 'prod-rs0',
    });
  });

  it('defaults the host from the service node for an unmanaged scope', async () => {
    apiMock.put.mockResolvedValue({ data: LONE_SCOPE });
    renderWithProviders(<PitrSettingDialog scope={LONE_SCOPE} onClose={vi.fn()} />);

    await waitFor(() => expect(screen.getByLabelText('Execution Host')).toHaveValue('rs0-a-node'));
    fireEvent.click(screen.getByRole('switch', { name: 'Enable PITR' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save and apply' }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith('/apps/backup_mongo/pitr/services/3', {
        hostname: 'rs0-a-node',
        enabled: true,
        compression: 's2',
        scope_kind: 'service',
        scope_value: '3',
      }),
    );
  });

  it('blocks an invalid oplog span', () => {
    renderWithProviders(<PitrSettingDialog scope={CLUSTER_SCOPE} onClose={vi.fn()} />);

    fireEvent.change(screen.getByLabelText('Oplog span (minutes)'), { target: { value: '0' } });

    expect(screen.getByRole('button', { name: 'Save and apply' })).toBeDisabled();
  });

  it('keeps the dialog open and shows the server error on failure', async () => {
    apiMock.put.mockRejectedValue(new Error('PBM is unreachable'));
    const onClose = vi.fn();
    renderWithProviders(<PitrSettingDialog scope={CLUSTER_SCOPE} onClose={onClose} />);

    fireEvent.click(screen.getByRole('button', { name: 'Save and apply' }));

    expect(await screen.findByTestId('pitr-save-error')).toHaveTextContent('PBM is unreachable');
    expect(onClose).not.toHaveBeenCalled();
  });
});

describe('savedNotice', () => {
  it('never announces a failed apply as in progress', () => {
    expect(savedNotice('prod-rs0', CLUSTER_SETTING)).toEqual({
      message: expect.stringContaining(
        'the apply did not complete successfully: The apply run ended failed',
      ),
      variant: 'error',
    });
  });

  it.each([
    ['applied', 'success', 'applied to the cluster'],
    ['applying', 'info', 'applying to the cluster'],
    ['unknown', 'warning', 'could not be confirmed'],
  ] as const)('words a %s apply as %s', (applyStatus, variant, text) => {
    const notice = savedNotice('prod-rs0', { ...CLUSTER_SETTING, apply_status: applyStatus });

    expect(notice.variant).toBe(variant);
    expect(notice.message).toContain(text);
  });
});

describe('buildPitrSettingBody', () => {
  it('omits empty optional fields and trims the rest', () => {
    expect(
      buildPitrSettingBody({
        hostname: 'h',
        enabled: false,
        oplogSpanMin: ' ',
        compression: 'zstd',
        credentialsPath: ' /creds ',
        scope: { scope_kind: 'cluster', scope_value: 'c1' },
      }),
    ).toEqual({
      hostname: 'h',
      enabled: false,
      compression: 'zstd',
      credentials_path: '/creds',
      scope_kind: 'cluster',
      scope_value: 'c1',
    });
  });
});
