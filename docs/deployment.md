# EC2 deployment and recovery

The production overlay gives Caddy ports 80 and 443, starts the dashboard over automatic HTTPS, and
disables Mailpit and Swagger. The optional AWS logging overlay enables CloudWatch Logs. AWS
deployment requires an account and authorization to incur costs. The repository ships Terraform
and local verification commands.

## Provision and deploy

1. Configure local AWS credentials with permission to provision VPC, IAM, EC2, and related resources.
   Optional inputs include `region`, `instance_type`, `ssh_cidr`, `key_name`, and `reports_bucket_name`.
   The default uses one x86 EC2 instance, one public subnet, and encrypted gp3. There is no NAT
   gateway or load balancer.
2. Review the plan. Run apply only when authorized.

```sh
terraform -chdir=infrastructure/terraform init
terraform -chdir=infrastructure/terraform validate
terraform -chdir=infrastructure/terraform plan -out=deploy.tfplan
terraform -chdir=infrastructure/terraform apply deploy.tfplan
```

3. Point the domain's DNS A record to `terraform -chdir=infrastructure/terraform output -raw public_ipv4`.
   The address can change on EC2 stop/start. Update DNS after address changes or allocate a static
   address if that cost is approved. TCP 80 and 443 let Caddy obtain and serve TLS certificates.
4. Connect using Systems Manager Session Manager. If you enabled a restricted SSH CIDR and EC2 key
   pair, connect as `ec2-user` with that key. Wait for cloud-init to finish. Copy the reviewed
   repository checkout to the host using your approved source-delivery method. For a private GitHub
   repository, use a read-only deployment identity or transfer a Git archive using your approved
   connection. Keep the private key on the workstation when transferring an archive.
5. On the host, create a mode-0600 `.env` from `.env.example` and set `SITE_ADDRESS`, `ADMIN_EMAIL`,
   and optionally `SMTP_HOST`, `SMTP_PORT`, `SMTP_STARTTLS=true`, and provider credentials.
   Leave `ADMIN_PASSWORD` blank to generate it in a volume. Set `CLOUDWATCH_ENABLED=true` and
   `AWS_REGION` for metrics. Use the Terraform output for `REPORTS_S3_BUCKET` if configured.

```sh
sudo docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build --wait
```

Include `-f docker-compose.aws.yml` to export gateway and store logs to CloudWatch. That overlay
expects the provisioned `/cloudshield/services` log group (or a configured equivalent with matching
IAM permissions). Runtime code uses the instance profile through IMDSv2. The host firewall limits
bridged IMDS traffic to the gateway's production IP. The host role limits CloudWatch metric writes
to the `CloudShield` namespace, log writes to the provisioned group, and optional S3 writes to the
encrypted report prefix. S3 blocks public access, denies insecure transport, and expires reports
after 30 days.

6. Verify HTTPS, sign in using the generated operator password, and inspect dependency status
   on **Cloud monitoring**. Verify CloudWatch publishing after one minute and archive a report if
   S3 is enabled. Review the deployment security group and confirm that only the intended web ports
   and optional SSH are public. The store, Redis, PostgreSQL, Mailpit, and metrics endpoint require an internal path.

Use explicit origin entries in `CORS_ORIGINS` only if you deploy the UI under another origin.
Caddy resets the forwarded address and the gateway trusts only Caddy's configured address. If
placing a load balancer in front of Caddy, reconfigure and verify the full trusted proxy chain so
the limit keys reflect client IPs. The default deployment listens for TCP HTTPS. HTTP/3 also
requires an explicit UDP 443 ingress rule if desired.

## PostgreSQL backup and restore

Stop changes during a scheduled restoration. Take backups with restrictive local permissions and
retain encrypted, off-instance copies. Back up the gateway and store databases separately.

```sh
umask 077
docker compose exec -T db pg_dump -U postgres -Fc shield > shield.dump
docker compose exec -T db pg_dump -U postgres -Fc storefront > storefront.dump
```

Verify dumps with a staging restore. For a production restore, first take a new backup, stop the
gateway and store, and then restore the selected dumps into pre-initialized databases whose owners
are the intended `shield` and `storefront` roles. The following restore removes existing
objects in those two databases that the dumps replace.

```sh
docker compose stop frontend gateway protected-app
docker compose exec -T db pg_restore --exit-on-error --single-transaction --clean --if-exists -U postgres -d shield < shield.dump
docker compose exec -T db pg_restore --exit-on-error --single-transaction --clean --if-exists -U postgres -d storefront < storefront.dump
docker compose up -d --wait
```

Use the same Compose file flags throughout for an AWS deployment. Preserve the generated database
role password volumes with the relevant recovery procedure. Restoring PostgreSQL into a freshly
initialized stack can reuse newly generated role passwords because these dumps contain database
objects and omit cluster roles. Signing-key replacement invalidates active JWTs. Redis persistence
protects short-lived block and rate state across service restarts. Its state can be recreated when
recovering the application, with loss of in-flight limits and active temporary blocks.

Destroying AWS infrastructure can remove the EC2 root volume. Download verified backups first.
An optional S3 bucket with objects must be drained or retained according to the deployment's policy.
