# PBM Backup plugin

This plugin generates PBM backups using logical and physical methods.
It also allows PBM configuration.
Restores are also supported for PHYSICAL backups.

## Point-in-time recovery (PITR)

In PBM, PITR (oplog slicing) is one setting for the whole cluster, so PMM Extensions
keeps it per cluster and not per backup task. Set it on the **PITR** tab of the
MongoDB Backups app: enabled, oplog span in minutes, and compression.

- **One setting per cluster.** All MongoDB inventory services with the same
  `cluster` value share one setting, so saving it from any of them changes it for
  all of them. A service with no `cluster` value has its own setting. The tab lists
  the services behind each setting, so you can spot a missing `cluster` label that
  has split one PBM cluster into two settings.
- **Saving applies it.** A save runs `pbm config --set pitr.*` on the chosen
  executor host straight away, through a per-cluster `mongodb-pitr-*` task. The tab
  shows whether the apply is running, applied, or failed. A setting PBM rejects is
  shown as failed, never as applied. After the change the apply waits 75 seconds,
  reads the config back, and fails if the cluster no longer holds the setting (for
  example because a backup starting at the same moment wrote back the old `pitr`
  section). If that happens, save again.
- **The executor host decides which cluster changes.** The apply connects with the
  MongoDB URI file on the executor host, like the backup tasks do. PMM Extensions
  does not check that the URI belongs to the cluster you selected, so a wrong host or
  credentials path changes another cluster and still shows as applied here.
- **One save at a time per cluster.** While a cluster's apply is starting or
  running, or its state cannot be confirmed, a new save is refused with 409. Two
  saves racing on the same cluster cannot both apply: the one that loses also gets
  409. A save also gets 409 if its service moved to another cluster after the page
  loaded.
- **An apply expires.** An apply writes to PBM within 5 minutes of its save or not at
  all, so a run that starts late, or that someone executes again from the Tasks API,
  cannot undo a newer save. If Tasks loses track of a run, a new save is accepted
  after 6 minutes. The executor host's clock must be right to within a minute.
- **Backups never change PITR.** Before each backup, PMM Extensions applies the
  task's storage and backup options with `pbm config --file`. It first reads the
  cluster's current `pitr` section and writes it back unchanged, so no backup run
  turns PITR on or off. If that read fails, or takes over 30 seconds three times in a
  row, the run fails before it writes any config. This also covers task groups created before PITR moved to the cluster.
  A PITR compression the cluster inherits from its backup compression stays
  inherited: the run checks the stored value with `pbm config --key` and does not
  write PBM's filled-in default back.
- **Unmanaged clusters are left alone.** Until you save a setting for a cluster,
  PMM Extensions never enables or disables PITR on it.
- **API.** `GET /api/apps/backup_mongo/pitr/scopes` lists every cluster with its
  services and setting. `GET` and `PUT /api/apps/backup_mongo/pitr/services/{service_id}`
  read and save the setting of a service's cluster. The backup create and update
  bodies no longer accept `pitr_enabled`, `pitr_oplog_span_min` or
  `pitr_compression`, and reject them with a 422 that points here.
- **Rolling back.** An older image cannot start on this app's `mongo_pitr_setting`
  schema. Before you switch to a release without the PITR tab, run
  `alembic --name extensions downgrade backup_mongo@base` in the current image. This
  deletes the saved settings. It does not touch PBM, so each cluster keeps the PITR
  state it last had until a backup task from the older release writes its own.

A PITR change made with the PBM CLI is not reflected in the stored setting. Check the
cluster with `pbm config` and save the setting again to bring them back in line.

## Pre-requisites


### 1. PSMDB

This plugin was tested with Debian 12
Any mongod version > 7.0 running with latest pbm should work
https://docs.percona.com/percona-server-for-mongodb/7.0/install/apt.html#procedure


### 2. PBM
https://docs.percona.com/percona-backup-mongodb/installation.html
This plugin does not configure PBM environment It assumes PBM CLI and its environment variables are configured either on a Replica Set secondary node, or a config/mongoS node when sharding.

Essentialy, PMM Extensions should have access to a Linux node that is able to run:

```
pbm status
pbm config
pbm backup
```

### 3. AWSCLI
Your target node needs read or write access to s3 buckets
You also need to provide an s3 compatible endpoint, (minio for instance)


Access Key alongside credentials should be available on Linux node:

```
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
unzip awscliv2.zip
sudo ./aws/install
aws configure
```

In a test environment, please follow:
https://min.io/docs/minio/linux/integrations/aws-cli-with-minio.html

Please make sure your pbm configuration looks similar to this block:

```
$ pbm config
storage:
  type: s3
  s3:
    region: us-east-1
    endpointUrl: http://192.168.0.47:9000/
    forcePathStyle: true
    bucket: pbm-physical
    prefix: data/pbm/backup
    credentials:
      access-key-id: '***'
      secret-access-key: '***'
    maxUploadParts: 10000
    storageClass: STANDARD
    insecureSkipTLSVerify: false
pitr:
  enabled: true
  compression: s2
backup:
  oplogSpanMin: 0
  compression: s2
restore: {}
```

Please check PBM configuration documentation for more details:

https://docs.percona.com/percona-backup-mongodb/install/initial-setup.html

### 4. PBM Helper script.

Backup, Config and Restore features rely on the following variables that contain filepaths with corresponding scripts:


```
PBM_CREATE_PHYSICAL=/home/percona/bin/pbm_create_physical.sh
PBM_CREATE_LOGICAL=/home/percona/bin/pbm_create_logical.sh
PBM_CREATE_CONFIG=/home/percona/bin/pbm_create_config.sh
PBM_CREATE_RESTORE=/home/percona/bin/pbm_create_restore.sh
```

Is is imperative that such variables are properly exported under nomad client agent's  node.

Here is a sample of what each script shoud contain:

```
# pbm_create_physical.sh
pbm backup --type=physical

# pbm_create_logical.sh
pbm backup --type=logical

# pbm_create_config.sh
env (for debugging)
echo "$NOMAD_META_CONFIG" | pbm config --file="-"

# pbm_create_restore.sh
sudo systemctl stop pbm-agent
sudo systemctl stop mongod
sudo rm -rf $LOCAL_DBPATH
sudo aws --endpoint-url http://192.168.0.47:9000 s3 cp s3://pbm-physical/data/pbm/backup/$BACKUP_NAME/ --recursive
curl -OL https://go.dev/dl/go1.24.0.linux-amd64.tar.gz
tar -xzf go1.24.0.linux-amd64.tar.gz
cd go/bin/
./go install github.com/klauspost/compress/s2/cmd/s2c@latest
DATAFILES=$(find $LOCAL_DBPATH -type f -name '*.s2')
for file in $DATAFILES; do
  sudo ~/go/bin/s2d --rm "$file"
done > /tmp/s2d_out.txt 2>&1
sudo chown -R mongod:mongod
sudo systemctl start mongod
sudo systemctl start pbm-agent
```




User

New server on an existing cluster
MongoDB
mongo_uri
pbm-agent


New node logical only
MongoDB
mongo_uri
pbm-agent
pbm config --force-resync con bucket
pbm restore
