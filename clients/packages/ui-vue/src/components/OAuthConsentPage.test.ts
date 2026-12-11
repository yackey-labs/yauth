import { flushPromises, mount } from "@vue/test-utils";
import { type Component, defineComponent, h, nextTick, shallowRef, Transition } from "vue";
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

/** Resolves when the browser has painted a few frames: long enough for a
 * zero-duration CSS transition to run its enter and leave hooks to the end. */
async function transitionsSettle() {
	for (let i = 0; i < 3; i++) {
		await flushPromises();
		await new Promise((resolve) => requestAnimationFrame(() => resolve(undefined)));
		await new Promise((resolve) => setTimeout(resolve, 20));
	}
}

const Dashboard = defineComponent({ render: () => h("div", { class: "dashboard" }, "Dashboard") });

/**
 * An app shell that fades between routes the way apps commonly do with
 * vue-router: <RouterView v-slot="{ Component }"><Transition mode="out-in">.
 * `navigate` swaps the routed component, as a route change would.
 */
function mountInRouteTransition() {
	const routed = shallowRef<Component>(Dashboard);
	const AppShell = defineComponent({
		setup: () => () =>
			h("main", [h(Transition, { name: "fade", mode: "out-in" }, () => h(routed.value))]),
	});
	const wrapper = mount(AppShell, {
		attachTo: document.body,
		// Run the real <Transition> so its enter/leave classes are applied.
		global: { stubs: { transition: false } },
	});
	return {
		wrapper,
		navigate: async (to: Component) => {
			routed.value = to;
			await nextTick();
		},
	};
}

/** Elements the route transition left mid-enter or mid-leave (e.g. at opacity 0). */
function strandedByTransition(root: Element): Element[] {
	return [...root.querySelectorAll("*")].filter((el) =>
		[...el.classList].some((c) => c.startsWith("fade-enter") || c.startsWith("fade-leave")),
	);
}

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

	// These three tests mount a real out-in <Transition>. Whether the old
	// two-root page strands depends on the Vue version, not on happy-dom:
	// Vue releases before 3.5.46 strand it (in real browsers too), and 3.5.46
	// and later do not. This repo's lockfile pins an affected Vue, so these
	// tests reproduce the blank page here, but would pass on main with a newer
	// Vue. The "root element" tests below are the guard on any Vue version:
	// a parent transition only ever sees one root node.
	describe("inside an app's out-in route transition", () => {
		it("shows the consent screen once the request loads", async () => {
			let resolve!: (r: Response) => void;
			vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((r) => (resolve = r))));
			const { wrapper, navigate } = mountInRouteTransition();

			await navigate(OAuthConsentPage);
			await transitionsSettle();
			expect(wrapper.find("[data-testid='consent-loading']").exists()).toBe(true);

			resolve(json(consentPayload));
			await transitionsSettle();

			expect(wrapper.text()).toContain("Authorize Payroll");
			expect(wrapper.find("[data-testid='consent-loading']").exists()).toBe(false);
			expect(strandedByTransition(wrapper.element)).toEqual([]);
			wrapper.unmount();
		});

		it("shows the error once the request fails", async () => {
			let resolve!: (r: Response) => void;
			vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((r) => (resolve = r))));
			const { wrapper, navigate } = mountInRouteTransition();

			await navigate(OAuthConsentPage);
			await transitionsSettle();
			resolve(json({ error_description: "unknown client" }, 400));
			await transitionsSettle();

			expect(wrapper.find("[data-testid='consent-error']").text()).toContain("unknown client");
			expect(strandedByTransition(wrapper.element)).toEqual([]);
			wrapper.unmount();
		});

		it("shows the consent screen when the request loads before the fade-in ends", async () => {
			vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(consentPayload)));
			const { wrapper, navigate } = mountInRouteTransition();

			await navigate(OAuthConsentPage);
			await transitionsSettle();

			expect(wrapper.text()).toContain("Authorize Payroll");
			expect(strandedByTransition(wrapper.element)).toEqual([]);
			wrapper.unmount();
		});
	});

	describe("root element", () => {
		/** The component's own root node, as a parent <Transition> sees it. */
		const rootOf = (wrapper: { vm: { $el: Node } }) => wrapper.vm.$el;

		it("stays the same node from loading through the consent screen", async () => {
			let resolve!: (r: Response) => void;
			vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((r) => (resolve = r))));
			const wrapper = mount(OAuthConsentPage);
			const rootWhileLoading = rootOf(wrapper) as Element;
			expect(rootWhileLoading.nodeType).toBe(Node.ELEMENT_NODE);
			expect(rootWhileLoading.querySelector("[data-testid='consent-loading']")).not.toBeNull();

			resolve(json(consentPayload));
			await flushPromises();

			expect(rootOf(wrapper)).toBe(rootWhileLoading);
			expect(rootWhileLoading.textContent).toContain("Authorize Payroll");
		});

		it("stays the same node from loading through the error", async () => {
			let resolve!: (r: Response) => void;
			vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((r) => (resolve = r))));
			const wrapper = mount(OAuthConsentPage);
			const rootWhileLoading = rootOf(wrapper) as Element;
			expect(rootWhileLoading.nodeType).toBe(Node.ELEMENT_NODE);

			resolve(json({ error_description: "unknown client" }, 400));
			await flushPromises();

			expect(rootOf(wrapper)).toBe(rootWhileLoading);
			expect(rootWhileLoading.querySelector("[data-testid='consent-error']")).not.toBeNull();
		});

		it("keeps the host's attributes on the root through every state", async () => {
			let resolve!: (r: Response) => void;
			vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((r) => (resolve = r))));
			const wrapper = mount(OAuthConsentPage, { attrs: { class: "host-page", id: "consent" } });
			const root = rootOf(wrapper) as Element;
			expect(root.className).toBe("host-page");
			expect(root.id).toBe("consent");

			resolve(json(consentPayload));
			await flushPromises();

			expect(rootOf(wrapper)).toBe(root);
			expect(root.className).toBe("host-page");
			expect(root.id).toBe("consent");
		});

		it("stays one element when the host's loading slot has several nodes", async () => {
			let resolve!: (r: Response) => void;
			vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((r) => (resolve = r))));
			const wrapper = mount(OAuthConsentPage, {
				slots: { loading: "<p class='host-loading'>Please wait</p><p>Still going</p>" },
			});
			const rootWhileLoading = rootOf(wrapper) as Element;
			expect(rootWhileLoading.nodeType).toBe(Node.ELEMENT_NODE);
			expect(rootWhileLoading.querySelector(".host-loading")).not.toBeNull();

			resolve(json(consentPayload));
			await flushPromises();

			expect(rootOf(wrapper)).toBe(rootWhileLoading);
			expect(rootWhileLoading.textContent).toContain("Authorize Payroll");
		});

		it("stays the same node through every state when the host drops the padding", async () => {
			let resolve!: (r: Response) => void;
			vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((r) => (resolve = r))));
			const wrapper = mount(OAuthConsentPage, { props: { noPadding: true } });
			const rootWhileLoading = rootOf(wrapper) as Element;
			expect(rootWhileLoading.nodeType).toBe(Node.ELEMENT_NODE);

			resolve(json(consentPayload));
			await flushPromises();

			expect(rootOf(wrapper)).toBe(rootWhileLoading);
			expect(rootWhileLoading.textContent).toContain("Authorize Payroll");
		});
	});

	describe("padding", () => {
		type State = "loading" | "consent" | "error";

		/** Mounts the page, drives it to `state`, and returns the block that state shows. */
		async function blockIn(state: State, props: { noPadding?: boolean } = {}) {
			if (state === "loading") {
				vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>(() => {})));
			} else if (state === "consent") {
				vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(consentPayload)));
			} else {
				vi.stubGlobal(
					"fetch",
					vi.fn().mockResolvedValue(json({ error_description: "unknown client" }, 400)),
				);
			}
			const wrapper = mount(OAuthConsentPage, { props });
			await flushPromises();
			const root = wrapper.element as Element;
			// The page's root is a plain wrapper; the state's block is its only child.
			expect(root.className).toBe("");
			expect(root.children).toHaveLength(1);
			return root.children[0] as Element;
		}

		const states: State[] = ["loading", "consent", "error"];

		it.each(states)("keeps the page's own padding in the %s state by default", async (state) => {
			const block = await blockIn(state);
			expect(block.classList).toContain("p-6");
			expect(block.classList).toContain("max-w-md");
		});

		it.each(states)("drops the page's own padding in the %s state with noPadding", async (state) => {
			const block = await blockIn(state, { noPadding: true });
			expect(block.classList).not.toContain("p-6");
			expect(block.classList).toContain("max-w-md");
			expect(block.classList).toContain("mx-auto");
		});

		it("leaves a host's own loading slot alone", async () => {
			vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>(() => {})));
			const wrapper = mount(OAuthConsentPage, {
				props: { noPadding: true },
				slots: { loading: "<p class='host-loading p-4'>Please wait</p>" },
			});
			expect(wrapper.find(".host-loading").classes()).toEqual(["host-loading", "p-4"]);
		});
	});
});
