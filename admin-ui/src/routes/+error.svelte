<script lang="ts">
  import { page } from '$app/state';
  import ErrorPage from '#lib/components/ErrorPage.svelte';
  import { homeOf } from '#lib/tenant.js';
</script>

<ErrorPage home={homeOf(page.url.pathname)} />
