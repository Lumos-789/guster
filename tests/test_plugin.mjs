import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { apply, inject, name, parseFrontmatter } from "../index.js";

function createAgent(registrations) {
  let active = true;
  const ctx = {
    inject(services, callback) {
      assert.deepEqual(services, ["skills"]);
      const disposers = [];
      callback({
        skills: {
          register(skill) {
            const registration = { skill, disposed: 0 };
            registrations.push(registration);
            const dispose = () => {
              registration.disposed += 1;
            };
            disposers.push(dispose);
            return dispose;
          },
        },
      });
      return {
        dispose() {
          if (!active) return;
          active = false;
          for (const dispose of disposers.reverse()) dispose();
        },
      };
    },
  };
  return { ctx };
}

function createHarness(agents = []) {
  const hostRegistrations = [];
  const listeners = new Map();
  const cleanups = [];
  const context = {
    skills: {
      register(skill) {
        hostRegistrations.push(skill);
      },
    },
    agents: {
      list() {
        return [...agents];
      },
    },
    on(event, listener) {
      const eventListeners = listeners.get(event) ?? [];
      eventListeners.push(listener);
      listeners.set(event, eventListeners);
      return () => {
        listeners.set(
          event,
          (listeners.get(event) ?? []).filter((item) => item !== listener),
        );
      };
    },
    effect(factory) {
      const dispose = factory();
      cleanups.push(dispose);
      return dispose;
    },
  };

  return {
    context,
    hostRegistrations,
    emit(event, payload) {
      for (const listener of listeners.get(event) ?? []) listener(payload);
    },
    dispose() {
      for (const cleanup of cleanups.reverse()) cleanup();
    },
  };
}

test("registers the bundled guster skills in host and agents", () => {
  const agentRegistrations = [];
  const agent = createAgent(agentRegistrations);
  const harness = createHarness([agent]);

  apply(harness.context);

  assert.equal(name, "guster");
  assert.deepEqual(inject, ["skills", "agents"]);
  assert.equal(harness.hostRegistrations.length, 2);
  assert.equal(agentRegistrations.length, 2);
  assert.deepEqual(
    harness.hostRegistrations.map((skill) => skill.name).sort(),
    ["guster", "guster-hub"],
  );
  for (const registration of agentRegistrations) {
    assert.ok(harness.hostRegistrations.includes(registration.skill));
  }
  const governance = harness.hostRegistrations.find((skill) => skill.name === "guster");
  const hub = harness.hostRegistrations.find((skill) => skill.name === "guster-hub");
  assert.match(governance.description, /agent context/);
  assert.match(hub.description, /Guster Hub/);
  for (const skill of harness.hostRegistrations) {
    assert.equal(skill.resourceBase.kind, "directory");
  }

  harness.emit("agent/disposed", { agent });
  for (const registration of agentRegistrations) {
    assert.equal(registration.disposed, 1);
  }
  harness.dispose();
});

test("manifest versions stay in sync", () => {
  const manifest = JSON.parse(
    readFileSync(new URL("../.zcode-plugin/plugin.json", import.meta.url), "utf8"),
  );
  const packageJson = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  const codex = JSON.parse(
    readFileSync(new URL("../.codex-plugin/plugin.json", import.meta.url), "utf8"),
  );
  const marketplace = JSON.parse(
    readFileSync(new URL("../marketplace.json", import.meta.url), "utf8"),
  );
  assert.equal(manifest.skills, "skills");
  assert.equal(manifest.version, packageJson.version);
  assert.equal(codex.version, packageJson.version);
  assert.equal(marketplace.plugins[0].version, packageJson.version);
  assert.equal(marketplace.plugins[0].icon, "./assets/guster/icon.png");
});

test("parseFrontmatter supports folded and literal multiline YAML descriptions", () => {
  const folded = parseFrontmatter(
    "---\nname: demo\ndescription: >-\n  First sentence\n  second part.\n---\n# Body\n",
    "SKILL.md",
  );
  assert.equal(folded.header.name, "demo");
  assert.equal(folded.header.description, "First sentence second part.");
  assert.equal(folded.body, "# Body\n");

  const literal = parseFrontmatter(
    "---\nname: demo-lit\ndescription: |\n  Line one\n  Line two\n---\nBody",
    "SKILL.md",
  );
  assert.equal(literal.header.description, "Line one\nLine two");
});

test("both skills tell the agent where the CLI lives", () => {
  for (const skillName of ["guster", "guster-hub"]) {
    const skillUrl = new URL(`../skills/${skillName}/SKILL.md`, import.meta.url);
    const source = readFileSync(skillUrl, "utf8");
    // the body is what the host hands the agent as skill content
    const body = source.replace(/^---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)/, "");
    assert.match(body, /`\.\.\/\.\.\/bin\/guster`/, `${skillName} names the launcher relative to its SKILL.md`);
    assert.match(body, /<plugin dir>\/bin\/guster/, `${skillName} names the launcher by plugin directory`);
    // the documented path is the real one: ../../bin/guster from the skill folder
    const launcher = fileURLToPath(new URL("../../bin/guster", skillUrl));
    assert.ok(existsSync(launcher), launcher);
  }
});
