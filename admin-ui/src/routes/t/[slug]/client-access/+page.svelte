<script lang="ts">
  // Portal & clients: the profiles that decide, per workspace, which clients
  // the portal and the CLI offer and what the developers' sandbox may reach.
  import Page from '#lib/components/page/Page.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import { m } from '#lib/paraglide/messages.js';
</script>

<Page
  title={m.client_access_title()}
  subtitle={m.client_access_subtitle()}
>
  <ProfilesManager kind="client_access" activate />
</Page>
