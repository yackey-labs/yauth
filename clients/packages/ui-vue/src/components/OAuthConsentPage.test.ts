import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import OAuthConsentPage from "./OAuthConsentPage.vue";

const authorizeQuery = "?response_type=code&client_id=app&state=s";

function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json" },
	});
}

const consentPayload = {
	client: {
		id: "app",
		name: "Payroll",
		logo_uri: "https://app.example/logo.png",
		source: "registered",
	},
	user: { id: "u1", email: "alice@example.com", display_name: "Alice" },
	scopes: ["openid"],
	csrf_token: "csrf",
	request_id: "req",
};

describe("OAuthConsentPage", () => {
	let assign: ReturnType<typeof vi.spyOn>;

	beforeEach(() => {
		window.history.replaceState({}, "", `/authorize${authorizeQuery}`);
		assign = vi.spyOn(window.location, "assign").mockImplementation(() => {});
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it("sends a signed-out user to login with redirect_to by default", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json({}, 401)));
		mount(OAuthConsentPage);
		await flushPromises();

		expect(assign).toHaveBeenCalledWith(
			`/login?redirect_to=${encodeURIComponent(`/authorize${authorizeQuery}`)}`,
		);
	});

	it("uses the host's login path and redirect parameter", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json({}, 401)));
		mount(OAuthConsentPage, {
			props: { loginPath: "/signin?tenant=acme", redirectParam: "redirect" },
		});
		await flushPromises();

		expect(assign).toHaveBeenCalledWith(
			`/signin?tenant=acme&redirect=${encodeURIComponent(`/authorize${authorizeQuery}`)}`,
		);
	});

	it("falls back to redirect_to when the redirect parameter is empty", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json({}, 401)));
		mount(OAuthConsentPage, { props: { redirectParam: "" } });
		await flushPromises();

		expect(assign).toHaveBeenCalledWith(
			`/login?redirect_to=${encodeURIComponent(`/authorize${authorizeQuery}`)}`,
		);
	});

	it("sends the user to sign in again when the session expires before they answer", async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(json(consentPayload))
			.mockResolvedValueOnce(json({ error: "unauthorized" }, 401));
		vi.stubGlobal("fetch", fetchMock);
		const wrapper = mount(OAuthConsentPage, { props: { redirectParam: "redirect" } });
		await flushPromises();

		const authorize = wrapper.findAll("button").find((b) => b.text() === "Authorize");
		await authorize!.trigger("click");
		await flushPromises();

		expect(assign).toHaveBeenCalledWith(
			`/login?redirect=${encodeURIComponent(`/authorize${authorizeQuery}`)}`,
		);
	});

	it("shows a loading state until the consent payload arrives", async () => {
		let resolve!: (r: Response) => void;
		vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((r) => (resolve = r))));
		const wrapper = mount(OAuthConsentPage);

		const loading = wrapper.find("[data-testid='consent-loading']");
		expect(loading.exists()).toBe(true);
		expect(loading.attributes("role")).toBe("status");

		resolve(json(consentPayload));
		await flushPromises();
		expect(wrapper.find("[data-testid='consent-loading']").exists()).toBe(false);
		expect(wrapper.text()).toContain("Payroll");
	});

	it("lets the host replace the loading and error states", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json({ error_description: "unknown client" }, 400)));
		const wrapper = mount(OAuthConsentPage, {
			slots: {
				loading: "<p class='host-loading'>Please wait</p>",
				error: `<template #error="scope"><p class="host-error">Oops: {{ scope.error }}</p></template>`,
			},
		});
		expect(wrapper.find(".host-loading").exists()).toBe(true);
		await flushPromises();

		expect(wrapper.find(".host-error").text()).toBe("Oops: unknown client");
	});

	it("announces a failed authorization request", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json({ error_description: "unknown client" }, 400)));
		const wrapper = mount(OAuthConsentPage);
		await flushPromises();

		const error = wrapper.find("[data-testid='consent-error']");
		expect(error.attributes("role")).toBe("alert");
		expect(error.text()).toContain("unknown client");
	});

	it("shows the app's name and logo and who is signed in", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(consentPayload)));
		const wrapper = mount(OAuthConsentPage);
		await flushPromises();

		expect(wrapper.find("img[data-testid='consent-client-logo']").attributes("src")).toBe(
			"https://app.example/logo.png",
		);
		const user = wrapper.find("[data-testid='consent-signed-in-user']");
		expect(user.text()).toContain("Alice");
		expect(user.text()).toContain("alice@example.com");
	});
});
