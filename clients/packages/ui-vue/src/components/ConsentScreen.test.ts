import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import ConsentScreen from "./ConsentScreen.vue";

const base = { requestId: "r", csrfToken: "c", clientId: "client-1" };

describe("ConsentScreen", () => {
	it("shows where a self-published client is published from", () => {
		const wrapper = mount(ConsentScreen, {
			props: { ...base, clientName: "Example App", clientHost: "app.example.com" },
		});
		const host = wrapper.find("[data-testid='consent-client-host']");
		expect(host.exists()).toBe(true);
		expect(host.text()).toContain("app.example.com");
		expect(host.text()).toContain("Self-published");
	});

	it("does not mark a registered client as self-published", () => {
		const wrapper = mount(ConsentScreen, { props: { ...base, clientName: "Example App" } });
		expect(wrapper.find("[data-testid='consent-client-host']").exists()).toBe(false);
	});

	it("warns when the code goes to localhost", () => {
		const wrapper = mount(ConsentScreen, {
			props: { ...base, clientName: "Desktop Tool", loopbackRedirect: true },
		});
		expect(wrapper.find("[data-testid='consent-loopback-warning']").exists()).toBe(true);
	});

	it("renders a client's name as text, not markup", () => {
		const wrapper = mount(ConsentScreen, {
			props: { ...base, clientName: "<img src=x onerror=alert(1)>", clientHost: "evil.example" },
		});
		expect(wrapper.find("img").exists()).toBe(false);
		expect(wrapper.text()).toContain("<img src=x onerror=alert(1)>");
	});
});

describe("ConsentScreen app and account", () => {
	it("shows the app's logo when it is an https URL", () => {
		const wrapper = mount(ConsentScreen, {
			props: { ...base, clientName: "Payroll", clientLogoUri: "https://app.example/logo.png" },
		});
		const logo = wrapper.find("img[data-testid='consent-client-logo']");
		expect(logo.attributes("src")).toBe("https://app.example/logo.png");
		expect(logo.attributes("alt")).toBe("Payroll logo");
	});

	it("shows no logo for any other kind of URL", () => {
		for (const uri of [
			"http://app.example/logo.png",
			"javascript:alert(1)",
			"data:image/svg+xml,<svg/>",
			"not a url",
		]) {
			const wrapper = mount(ConsentScreen, { props: { ...base, clientLogoUri: uri } });
			expect(wrapper.find("img").exists()).toBe(false);
		}
	});

	it("says who is signed in", () => {
		const wrapper = mount(ConsentScreen, {
			props: { ...base, userName: "Alice", userEmail: "alice@example.com" },
		});
		const user = wrapper.find("[data-testid='consent-signed-in-user']");
		expect(user.text()).toContain("Alice");
		expect(user.text()).toContain("alice@example.com");
	});

	it("falls back to the email when the user has no name", () => {
		const wrapper = mount(ConsentScreen, { props: { ...base, userEmail: "alice@example.com" } });
		expect(wrapper.find("[data-testid='consent-signed-in-user']").text()).toContain(
			"alice@example.com",
		);
	});

	it("treats a blank name as no name", () => {
		for (const userName of ["", "   "]) {
			const wrapper = mount(ConsentScreen, {
				props: { ...base, userName, userEmail: "alice@example.com" },
			});
			const text = wrapper.find("[data-testid='consent-signed-in-user']").text();
			expect(text).toBe("Signed in as alice@example.com");
		}
	});

	it("names the client by its id when its name is blank", () => {
		const wrapper = mount(ConsentScreen, { props: { ...base, clientName: "" } });
		expect(wrapper.find("h2").text()).toBe("Authorize client-1");
	});
});

describe("ConsentScreen decisions", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it("announces a failed decision", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ error_description: "request_id not found or expired" }), {
					status: 400,
				}),
			),
		);
		const wrapper = mount(ConsentScreen, { props: base });
		await wrapper.findAll("button").find((b) => b.text() === "Authorize")!.trigger("click");
		await flushPromises();

		const error = wrapper.find("[role='alert']");
		expect(error.text()).toContain("request_id not found or expired");
	});

	it("reports an expired session and tells the user to sign in again", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 401 })));
		const wrapper = mount(ConsentScreen, { props: base });
		await wrapper.findAll("button").find((b) => b.text() === "Authorize")!.trigger("click");
		await flushPromises();

		expect(wrapper.emitted("sessionExpired")).toHaveLength(1);
		expect(wrapper.find("[role='alert']").text()).toContain("Sign in again");
	});

	it("still emits error on an expired session, for hosts that only listen to it", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 401 })));
		const wrapper = mount(ConsentScreen, { props: base });
		await wrapper.findAll("button").find((b) => b.text() === "Authorize")!.trigger("click");
		await flushPromises();

		const errors = wrapper.emitted("error") as Error[][];
		expect(errors).toHaveLength(1);
		expect(errors[0]?.[0]?.message).toContain("Sign in again");
	});

	it("keeps both buttons disabled once the session has expired", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 401 })));
		const wrapper = mount(ConsentScreen, { props: base });
		await wrapper.findAll("button").find((b) => b.text() === "Authorize")!.trigger("click");
		await flushPromises();

		for (const button of wrapper.findAll("button")) {
			expect(button.attributes("disabled")).toBeDefined();
		}
	});

	it("starts afresh when the host hands it a new authorization request", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 401 })));
		const wrapper = mount(ConsentScreen, { props: base });
		await wrapper.findAll("button").find((b) => b.text() === "Authorize")!.trigger("click");
		await flushPromises();

		await wrapper.setProps({ requestId: "r2", csrfToken: "c2" });

		expect(wrapper.find("[role='alert']").exists()).toBe(false);
		for (const button of wrapper.findAll("button")) {
			expect(button.attributes("disabled")).toBeUndefined();
		}
	});

	it("clears a failed decision's message when the CSRF token is renewed", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ error_description: "invalid csrf token" }), { status: 400 }),
			),
		);
		const wrapper = mount(ConsentScreen, { props: base });
		await wrapper.findAll("button").find((b) => b.text() === "Authorize")!.trigger("click");
		await flushPromises();
		expect(wrapper.find("[role='alert']").exists()).toBe(true);

		await wrapper.setProps({ csrfToken: "c2" });

		expect(wrapper.find("[role='alert']").exists()).toBe(false);
	});
});
