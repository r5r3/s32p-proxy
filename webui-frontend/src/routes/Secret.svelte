<!-- The "secret issued" view (design §7.4): the one view in this application
     with a hard requirement — if somebody leaves without copying, the secret is
     gone for good and their only recourse is to rotate again or create another
     key.

     So: an explicit acknowledgement rather than a toast or an auto-redirect,
     the secret as real text with a copy button, the config snippets they would
     otherwise assemble by hand, and — for the reload that loses it — a page
     that says what happened instead of looking broken. -->
<script lang="ts">
  import Button from "../lib/Button.svelte";
  import CopyBlock from "../lib/CopyBlock.svelte";
  import Notice from "../lib/Notice.svelte";
  import Page from "../lib/Page.svelte";
  import { t } from "../lib/i18n.svelte";
  import { forget, issuedFor } from "../lib/issued.svelte";
  import { intercept, navigate, routeParams } from "../lib/router.svelte";
  import { loadS3, s3Facts } from "../lib/s3.svelte";

  const accessKey = $derived(routeParams().key ?? "");
  const shown = $derived(issuedFor(accessKey));
  const s3 = $derived(s3Facts());
  // Unset until an operator has written `server.public_endpoint` on the proxy.
  // A snippet that looks ready and is not would be worse than one that says
  // what is missing (§12 Q13).
  const endpoint = $derived(s3.endpoint ?? "<endpoint>");
  const region = $derived(s3.region ?? "us-east-1");

  // This page is public (§7.4: it renders in-memory state, and putting it
  // behind a session would let a network blip unmount the one view a secret
  // appears in), but the call it makes is not — so it can only ever answer
  // for somebody who is still signed in. Which is everybody who reaches this
  // view the way it is reached: straight from creating a key.
  $effect(() => {
    void loadS3();
  });

  const rclone = $derived(
    shown === null
      ? ""
      : [
          "[s32p]",
          "type = s3",
          "provider = Other",
          `endpoint = ${endpoint}`,
          `region = ${region}`,
          `access_key_id = ${shown.key.access_key}`,
          `secret_access_key = ${shown.key.secret_key}`,
          "force_path_style = true",
          "no_check_bucket = true",
        ].join("\n"),
  );

  const awsCredentials = $derived(
    shown === null
      ? ""
      : [
          "[s32p]",
          `aws_access_key_id = ${shown.key.access_key}`,
          `aws_secret_access_key = ${shown.key.secret_key}`,
        ].join("\n"),
  );

  const awsConfig = $derived(
    ["[profile s32p]", `region = ${region}`, `endpoint_url = ${endpoint}`].join("\n"),
  );

  /** The MinIO client's whole file, which is what a first use needs. `path` on,
   *  as rclone's `force_path_style`: virtual-hosted addressing needs names and
   *  a certificate a deployment may not have. */
  const minio = $derived(
    shown === null
      ? ""
      : JSON.stringify(
          {
            version: "10",
            aliases: {
              s32p: {
                url: endpoint,
                accessKey: shown.key.access_key,
                secretKey: shown.key.secret_key,
                api: "S3v4",
                path: "on",
              },
            },
          },
          null,
          2,
        ),
  );

  function acknowledge(): void {
    forget();
    // `replace`, so the address that showed a secret is not a place the back
    // button returns to (§7.4).
    navigate("/", { replace: true });
  }
</script>

<Page>
  {#if shown === null}
    <!-- A reload, a bookmark, or the back button after acknowledging. All the
         same thing, and all of them need the same sentence rather than a blank
         page or a silent redirect. -->
    <h1>{t("secret.goneHeading")}</h1>
    <p>{t("secret.goneBody")}</p>
    <a href="/" onclick={intercept}>{t("secret.back")}</a>
  {:else}
    <h1>
      {shown.rotated
        ? t("secret.rotatedHeading", { key: shown.key.access_key })
        : t("secret.createdHeading")}
    </h1>

    <Notice>
      {t("secret.warning")}
      {#if shown.rotated}{" "}{t("secret.rotatedWarning")}{/if}
    </Notice>

    <CopyBlock label={t("secret.accessKey")} text={shown.key.access_key} />
    <CopyBlock label={t("secret.secretKey")} text={shown.key.secret_key} />

    <details>
      <summary>{t("secret.snippets")}</summary>
      {#if s3.endpoint === undefined}
        <p class="hint">{t("secret.noEndpoint")}</p>
      {/if}
      <CopyBlock label="~/.config/rclone/rclone.conf" text={rclone} />
      <CopyBlock label="~/.aws/credentials" text={awsCredentials} />
      <CopyBlock label="~/.aws/config" text={awsConfig} />
      <CopyBlock label="~/.mcli/config.json" text={minio} />
      <p class="hint">{t("secret.minioExisting")}</p>
    </details>

    <Button variant="primary" onclick={acknowledge}>{t("secret.acknowledge")}</Button>
  {/if}
</Page>

<style>

  .hint {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  summary {
    cursor: pointer;
    font-weight: var(--text-weight-semibold);
    margin-bottom: var(--space-md);
  }

  details {
    margin-bottom: var(--space-xl);
  }
</style>
