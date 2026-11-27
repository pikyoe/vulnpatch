// Demo app: greets by name, using minimist to parse argv.
// The minimist import below is the reachability evidence VulnPatch finds:
// GHSA-xvch-5gv4-984h (Prototype Pollution) affects minimist < 1.2.6.
import minimist from "minimist";

export function greet(argv) {
  const args = minimist(argv, { string: ["name"], default: { name: "world" } });
  return `Hello, ${args.name}!`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(greet(process.argv.slice(2)));
}
