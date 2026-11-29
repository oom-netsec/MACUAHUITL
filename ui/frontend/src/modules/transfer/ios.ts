import type { TransferReady } from "./api";

// Comandos de IOS 15.x para usar el servidor recién abierto (sintaxis sin validar en laboratorio).
// IOS no deja elegir el puerto de tftp, ftp, scp ni sftp: llega al estándar y la redirección lo lleva al nuestro; http sí lleva puerto.
export function splitListen(addr: string): { host: string; port: number } {
  const i = addr.lastIndexOf(":");
  return { host: addr.slice(0, i).replace(/^\[|\]$/g, ""), port: Number(addr.slice(i + 1)) };
}

// Un nombre con controles (salto de línea, ESC…) o de formato (bidi, ancho cero) pegaría una línea de más o una distinta de la que se lee en IOS: no se genera orden para él.
export const unsafeName = (n: string): boolean => /[\p{Cc}\p{Cf}\u2028\u2029]/u.test(n);

export function iosCommands(r: Pick<TransferReady, "protocol" | "subprotocol" | "listening" | "user" | "password" | "files">, write: boolean, ph: { ip: string; file: string }): string[] {
  const { host: h, port } = splitListen(r.listening);
  const ip = /^(0\.0\.0\.0|::)$/.test(h) ? ph.ip : h.includes(":") ? `[${h}]` : h;
  const names = (r.files?.length ? r.files : write ? [] : [ph.file]).filter((n) => !unsafeName(n));
  const out: string[] = [];
  // ssh abre los dos; con un solo subprotocolo, ese. Solo «scp» y «sftp» fijos entran a la URL, nunca lo que mande el núcleo.
  const schemes = r.protocol === "ssh" ? (r.subprotocol === "scp" || r.subprotocol === "sftp" ? [r.subprotocol] : ["scp", "sftp"]) : [r.protocol];
  const url = (path: string, scheme: string) => {
    switch (scheme) {
      case "ftp": return `ftp://${r.user}:${r.password}@${ip}/${path}`;
      case "scp": case "sftp": return `${scheme}://${r.user}@${ip}/${path}`;
      case "http": return `http://${ip}:${port}/${path}`;
      default: return `tftp://${ip}/${path}`;
    }
  };
  for (const n of names) for (const s of schemes) out.push(`copy ${url(n, s)} flash:`);
  if (write && r.protocol !== "http") for (const s of schemes) out.push(`copy running-config ${url("r1-config.txt", s)}`);
  return out;
}

// Nombre del servidor en pantalla: ssh abre SCP y SFTP; con un solo subprotocolo (abierto desde mctl) lo dice.
export const protoLabel = (p: string, sub?: string): string => (p === "ssh" ? (sub === "scp" || sub === "sftp" ? `SSH (${sub.toUpperCase()})` : "SSH (SCP/SFTP)") : p.toUpperCase());
