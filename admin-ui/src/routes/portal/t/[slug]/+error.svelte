<script lang="ts">
  import { page } from '$app/state';
  import ErrorPage from '#lib/components/ErrorPage.svelte';
  import { pthref } from '#lib/tenant.js';
</script>

<ErrorPage home={pthref(page.params.slug ?? '', '/')} />
