<script setup lang="ts">
import { onMounted, ref } from "vue";
import ConsentScreen from "./ConsentScreen.vue";
import { isSafeRedirect } from "../safe-redirect";

const props = defineProps<{
	/** Auth API base URL (default "/api/auth"). */
	authBaseUrl?: string;
	/**
	 * Where to send an unauthenticated user. The current URL (authorize request
	 * + query) is appended under `redirectParam` so the flow resumes after
	 * login. A path that already has a query string keeps it. Default "/login".
	 */
	loginPath?: string;
	/**
	 * Query parameter the login page reads the return path from. Default
	 * "redirect_to"; set "redirect" for a login page that reads `?redirect=`.
	 */
	redirectParam?: string;
	/**
	 * Per-scope descriptions, keyed by scope name — mirror your server's
	 * `mcpauth.Config.Scopes` catalog so users see plain language.
	 */
	scopeDescriptions?: Record<string, string>;
	/**
	 * Drop the page's own padding (`p-6`) from the consent screen and the
	 * default loading and error states, so a host that places the page inside
	 * its own card sets the spacing. Default false: the page keeps its padding.
	 */
	noPadding?: boolean;
}>();

/**
 * The consent payload from GET /oauth/authorize: a nested `client` object and a
 * `scopes` array, per the huma-native Go server's consent response.
 */
interface ConsentPayload {
	client?: {
		id: string;
		name?: string;
		logo_uri?: string;
		/**
		 * "registered", "dynamic_registration", or "metadata_document"
		 * (self-published).
		 */
		source?: string;
		/** Host a self-published client is published from. */
		host?: string;
		loopback_redirect?: boolean;
	};
	scopes?: string[];
	/** The signed-in user the decision is made for. */
	user?: {
		id: string;
		email?: string;
		display_name?: string;
	};
	csrf_token: string;
	request_id: string;
	redirect_url?: string;
}

const baseUrl = props.authBaseUrl ?? "/api/auth";
const payload = ref<ConsentPayload | null>(null);
const error = ref<string | null>(null);

const clientIdOf = (p: ConsentPayload) => p.client?.id;
const clientNameOf = (p: ConsentPayload) => p.client?.name;
const clientHostOf = (p: ConsentPayload) =>
	p.client?.source === "metadata_document" ? p.client.host : undefined;
const scopesOf = (p: ConsentPayload): string[] => (Array.isArray(p.scopes) ? p.scopes : []);

function sendToLogin() {
	const here = window.location.pathname + window.location.search;
	const loginPath = props.loginPath ?? "/login";
	const param = encodeURIComponent(props.redirectParam || "redirect_to");
	const separator = loginPath.includes("?") ? "&" : "?";
	window.location.assign(`${loginPath}${separator}${param}=${encodeURIComponent(here)}`);
}

onMounted(async () => {
	try {
		const res = await fetch(
			`${baseUrl}/oauth/authorize${window.location.search}`,
			{
				method: "GET",
				credentials: "include",
				headers: { Accept: "application/json" },
			},
		);

		if (res.status === 401) {
			sendToLogin();
			return;
		}

		const body = (await res.json().catch(() => null)) as
			| (ConsentPayload & { error?: string; error_description?: string })
			| null;
		if (!res.ok) {
			throw new Error(
				body?.error_description ?? body?.error ?? "Failed to start authorization",
			);
		}
		// Consent already on file: the server returns the redirect directly.
		if (body?.redirect_url) {
			if (!isSafeRedirect(body.redirect_url)) {
				throw new Error("Blocked unsafe redirect target");
			}
			window.location.assign(body.redirect_url);
			return;
		}
		payload.value = body;
	} catch (err) {
		error.value = err instanceof Error ? err.message : String(err);
	}
});
</script>

<!--
  OAuthConsentPage is a drop-in route for the SPA path you advertise as the
  authorization endpoint (e.g. "/authorize" — what mcpauth.Mount rewrites
  authorization_endpoint to). Mount it at that route and it handles the whole
  browser side of the yauth oauth2-server flow: GET /oauth/authorize with the
  session cookie, redirect to login on 401, follow redirect_url when consent is
  already granted, otherwise render <ConsentScreen> with the signed
  request_id + csrf_token. The `loading` slot replaces the default loading
  state, and the `error` slot (scoped: `{ error }`) the default error.

  The page keeps one root <div> through loading, consent and error, so a
  parent <Transition> (an app's out-in route fade) tracks the same element the
  whole time. Swapping the root itself would strand the consent screen in the
  transition's enter state, e.g. at opacity 0. Attributes passed to the page
  land on that div.

  A host that places the page inside its own card can pass `no-padding` to
  drop the page's own p-6 inset in every state. Use the prop rather than CSS
  that reaches into the page's DOM: the page's direct child is that root div,
  and its inner structure is not part of the API.

  Example (vue-router):
    { path: "/authorize", component: OAuthConsentPage }
-->
<template>
	<div>
		<ConsentScreen
			v-if="payload"
			:auth-base-url="baseUrl"
			:client-id="clientIdOf(payload)"
			:client-name="clientNameOf(payload)"
			:client-host="clientHostOf(payload)"
			:client-logo-uri="payload.client?.logo_uri"
			:user-name="payload.user?.display_name"
			:user-email="payload.user?.email"
			:loopback-redirect="payload.client?.loopback_redirect === true"
			:scopes="scopesOf(payload)"
			:scope-descriptions="scopeDescriptions"
			:request-id="payload.request_id"
			:csrf-token="payload.csrf_token"
			:no-padding="noPadding"
			@session-expired="sendToLogin"
		/>
		<slot v-else-if="error" name="error" :error="error">
			<div
				:class="['mx-auto max-w-md text-sm text-destructive', { 'p-6': !noPadding }]"
				role="alert"
				data-testid="consent-error"
			>
				{{ error }}
			</div>
		</slot>
		<slot v-else name="loading">
			<div
				:class="['mx-auto max-w-md text-center text-sm text-muted-foreground', { 'p-6': !noPadding }]"
				role="status"
				data-testid="consent-loading"
			>
				Loading authorization request…
			</div>
		</slot>
	</div>
</template>
