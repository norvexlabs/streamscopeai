<script lang="ts">
  import { page } from '$app/state';
  import ErrorPage from '#lib/components/ErrorPage.svelte';
  import { thref } from '#lib/tenant.js';
</script>

<ErrorPage home={thref(page.params.slug ?? '', '/')} />
