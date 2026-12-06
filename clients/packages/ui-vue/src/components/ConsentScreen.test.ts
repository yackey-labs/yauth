import { mount } from "@vue/test-utils";
import { describe, expect, it } from "vitest";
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

	it("warns when the client only redirects to localhost", () => {
		const wrapper = mount(ConsentScreen, {
			props: { ...base, clientName: "Desktop Tool", loopbackRedirectsOnly: true },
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
