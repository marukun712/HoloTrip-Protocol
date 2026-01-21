import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { z } from "zod";

export interface Transport {
	send(data: string): Promise<void>;
	onMessage(callback: (data: string) => void): void;
}

export const Ref = z.object({
	pk: z.hex(),
	id: z.uuid(),
});

export const UnSigned = z.object({
	session: z.uuid(),
	from: z.uuid(),
	to: z.uuid(),
	name: z.string(),
	message: z.string(),
});

export const SignedMessage = z.object({
	session: z.uuid(),
	from: z.uuid(),
	to: z.uuid(),
	name: z.string(),
	message: z.string(),
	sig: z.hex(),
});

const ControlMessage = z.object({
	type: z.enum(["OPEN", "ACCEPT"]),
	session: z.uuid(),
	from: Ref,
	to: Ref,
	sig: z.hex(),
});

export type RefType = z.infer<typeof Ref>;
export type UnSignedType = z.infer<typeof UnSigned>;
export type SignedType = z.infer<typeof SignedMessage>;
export type ControlType = z.infer<typeof ControlMessage>;

type Session = {
	state: "open" | "active";
	count: number;
	target: RefType;
};

export class TurnManager {
	id: string;

	pk: string;
	private sk: string;

	private transport: Transport;
	private name: string;
	private maxTurn: number;

	private sessions: Map<string, Session> = new Map();
	private generate: (from: string, text: string) => Promise<string>;

	constructor(
		transport: Transport,
		name: string,
		pk: string,
		sk: string,
		generate: (from: string, text: string) => Promise<string>,
		maxTurn: number = 3,
	) {
		this.id = crypto.randomUUID();
		this.pk = pk;
		this.sk = sk;
		this.name = name;
		this.transport = transport;
		this.generate = generate;
		this.maxTurn = maxTurn;
	}

	async hello(target: RefType): Promise<void> {
		const sessionId = crypto.randomUUID();

		this.sessions.set(sessionId, {
			state: "open",
			target,
			count: 0,
		});

		const openMsg = {
			type: "OPEN",
			session: sessionId,
			from: { pk: this.pk, id: this.id },
			to: target,
		};

		const sig = await ed25519.sign(
			new TextEncoder().encode(JSON.stringify(openMsg)),
			hexToBytes(this.sk),
		);

		await this.transport.send(
			JSON.stringify({ ...openMsg, sig: bytesToHex(sig) }),
		);
	}

	async speak(sessionId: string, message: string, target: string) {
		const msg: UnSignedType = {
			session: sessionId,
			from: this.id,
			to: target,
			name: this.name,
			message,
		};

		const sig = await ed25519.sign(
			new TextEncoder().encode(JSON.stringify(msg)),
			hexToBytes(this.sk),
		);

		const signedMsg: SignedType = {
			...msg,
			sig: bytesToHex(sig),
		};

		await this.transport.send(JSON.stringify(signedMsg));
	}

	listen(): void {
		this.transport.onMessage(async (raw: string) => {
			try {
				const parsed = JSON.parse(raw);

				if (parsed.type === "OPEN" || parsed.type === "ACCEPT") {
					const { sig, ...rest } = ControlMessage.parse(parsed);

					const verified = ed25519.verify(
						hexToBytes(sig),
						new TextEncoder().encode(JSON.stringify(rest)),
						hexToBytes(rest.from.pk),
					);
					if (!verified) return;
					if (rest.to.id !== this.id || rest.to.pk !== this.pk) return;

					if (rest.type === "OPEN") {
						const acceptMsg = {
							type: "ACCEPT",
							session: rest.session,
							from: { pk: this.pk, id: this.id },
							to: rest.from,
						};

						const sig = await ed25519.sign(
							new TextEncoder().encode(JSON.stringify(acceptMsg)),
							hexToBytes(this.sk),
						);

						await this.transport.send(
							JSON.stringify({ ...acceptMsg, sig: bytesToHex(sig) }),
						);

						this.sessions.set(rest.session, {
							state: "active",
							target: rest.from,
							count: 0,
						});
						return;
					}

					if (rest.type === "ACCEPT") {
						const session = this.sessions.get(rest.session);
						if (!session || session.target.pk !== rest.from.pk) return;

						session.state = "active";
						this.sessions.set(rest.session, session);

						const greet = await this.generate(
							"system",
							`あなたとして短く挨拶してみましょう。`,
						);
						await this.speak(rest.session, greet, rest.from.id);
						return;
					}
				}

				const { sig, ...rest } = SignedMessage.parse(parsed);

				if (rest.to !== this.id) return;

				const session = this.sessions.get(rest.session);
				if (!session || session.state !== "active") return;

				if (rest.from !== session.target.id) return;

				const verified = ed25519.verify(
					hexToBytes(sig),
					new TextEncoder().encode(JSON.stringify(rest)),
					hexToBytes(session.target.pk),
				);
				if (!verified) return;

				if (session.count + 1 >= this.maxTurn) {
					const res = await this.generate(
						"system",
						`相手に別れの挨拶をしましょう。`,
					);
					await this.speak(rest.session, res, rest.from);
					this.sessions.delete(rest.session);
					return;
				}

				const res = await this.generate(rest.name, rest.message);
				await this.speak(rest.session, res, rest.from);

				this.sessions.set(rest.session, {
					...session,
					count: session.count + 1,
				});
			} catch (e) {
				console.error(e);
			}
		});
	}
}
