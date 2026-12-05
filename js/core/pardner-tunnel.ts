// Jebediah extension (additive module) — a NetTunnel that carries the guest's mesh traffic
// through a Jebediah daemon instead of Tailscale. Talks plain WebSocket to the daemon's
// net relay (`/net/tunnel`); no closed-source dependency, nothing Jebediah-specific beyond
// a URL. See docs/1.sdk/6.pardner.md and the Jebediah design doc (design/jkernel.md).
//
// Usage:
//   import { createKernel, directBackend } from "unkernel";
//   import { pardnerTunnel } from "./core/pardner-tunnel.ts";
//   const vm = await createKernel({ net: directBackend(), netTunnel: pardnerTunnel("ws://127.0.0.1:12345", "linuxbox") });
//
// The guest gets its mesh address from the daemon (welcome message) and reaches other
// Jebediah guests by name or address; inbound connections to the guest's services work
// because the guest owns its tunnel address. Outbound beyond the mesh still goes through
// the backend (direct in Node, Wisp or a custom one in browsers).

import type { NetTunnel } from "./net.ts";

export interface PardnerTunnelOptions {
	/** Jebediah daemon base URL: "ws://127.0.0.1:12345" (Node) or the same host over wss for remote setups. */
	url: string;
	/** The guest's name on the mesh (its room name). Default "jkernel". */
	name?: string;
}

const ipToStr = (n: number): string => `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;

/**
 * A layer-3 tunnel beside the backend (NetTunnel) whose mesh is a Jebediah daemon's net
 * relay. While it has no address yet (before welcome), nothing routes and sendPacket()
 * returns false — the guest sees ICMP host unreachable, never a silent black hole.
 */
export class PardnerTunnel implements NetTunnel {
	#ws: WebSocket;
	#name: string;
	#ipv4 = 0; // 0 while unregistered (nothing routes then)
	#remotes = new Map<string, number>(); // name -> ipv4 (learned from welcome/table messages)
	#byIp = new Map<number, string>(); // ipv4 -> name
	#closed = false;

	constructor(opts: PardnerTunnelOptions) {
		this.#name = opts.name ?? "jkernel";
		const base = opts.url.replace(/\/+$/, "");
		this.#ws = new WebSocket(`${base}/net/tunnel?guest=${encodeURIComponent(this.#name)}`);
		this.#ws.binaryType = "arraybuffer";
		this.#ws.onmessage = (ev: MessageEvent) => {
			if (typeof ev.data === "string") this.#onControl(JSON.parse(ev.data));
			else this.onPacket?.(new Uint8Array(ev.data as ArrayBuffer));
		};
	}

	/** The guest's mesh address; 0 until the daemon's welcome arrives. */
	get ipv4(): number { return this.#ipv4; }
	/**
	 * NOT owned in-guest (v0): claiming ownership would make kwnet pass inbound packets
	 * through unrewritten for an interface the guest never configured — and drop them.
	 * Returning 0 keeps rewrite mode: egress 10.0.2.15 → mesh address, ingress mesh
	 * address → 10.0.2.15 (the guest's real interface). A dummy in-guest interface with
	 * the mesh IP (Tailscale-style tailscale0) is a later phase.
	 */
	get guestAddress(): number { return 0; }
	readonly mtu = 1280;

	routesIPv4(dst: number): boolean {
		return dst !== this.#ipv4 && this.#byIp.has(dst);
	}

	sendPacket(ip: Uint8Array): boolean {
		if (this.#closed || this.#ws.readyState !== WebSocket.OPEN) return false; // no route yet — honest
		this.#ws.send(ip);
		return true;
	}

	/** Set by NetStack: packets from the tunnel for `ipv4`. */
	onPacket: ((ip: Uint8Array) => void) | null = null;

	/**
	 * Synchronous, per the NetTunnel contract (net.ts answers guest DNS with it):
	 * own name -> its address (null while unregistered: SERVFAIL, never the backend's);
	 * a learned remote name -> its addresses; anything else -> undefined (the backend
	 * resolves it — mesh names are only what the daemon has told us about).
	 */
	resolve(name: string): string[] | null | undefined {
		const n = name.toLowerCase();
		if (n === this.#name) return this.#ipv4 ? [ipToStr(this.#ipv4)] : null;
		const ip = this.#remotes.get(n);
		return ip !== undefined ? [ipToStr(ip)] : undefined;
	}

	guestReset(): void {
		// The guest reconfigured (DHCP discover): re-register. The daemon keeps the address.
		if (this.#ws.readyState === WebSocket.OPEN) this.#ws.send(JSON.stringify({ t: "hello", name: this.#name }));
	}

	close(): void | Promise<void> {
		this.#closed = true;
		try { this.#ws.close(); } catch {}
	}

	#onControl(ctl: Record<string, unknown>): void {
		const t = String(ctl.t ?? "");
		if (t === "welcome") {
			this.#ipv4 = Number(ctl.ipv4) || 0;
			for (const [name, ip] of Object.entries((ctl.remotes as Record<string, number>) ?? {})) this.#learn(name, ip);
		} else if (t === "table") {
			for (const [name, ip] of Object.entries((ctl.remotes as Record<string, number>) ?? {})) this.#learn(name, ip);
		}
	}

	#learn(name: string, ip: number): void {
		const n = name.toLowerCase();
		const prev = this.#remotes.get(n);
		if (prev !== undefined && prev !== ip) this.#byIp.delete(prev);
		this.#remotes.set(n, ip >>> 0);
		this.#byIp.set(ip >>> 0, n);
	}

	/** Diagnostics: the guest's mesh address as dotted quads ("0.0.0.0" while unregistered). */
	get address(): string { return this.#ipv4 ? ipToStr(this.#ipv4) : "0.0.0.0"; }
}

export function pardnerTunnel(url: string, name?: string): PardnerTunnel {
	return new PardnerTunnel({ url, name });
}
