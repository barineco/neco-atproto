import { compile } from "@barineco/basalt-compiler";
import { build } from "esbuild";
import { cp, mkdir, readFile, rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const dashboardRoot = fileURLToPath(new URL("..", import.meta.url));
const sourceDir = `${dashboardRoot}src`;
const distDir = `${dashboardRoot}dist`;

const jsx = {
  name: "basalt-jsx",
  setup(buildApi) {
    buildApi.onLoad({ filter: /\.tsx$/ }, async args => {
      const source = await readFile(args.path, "utf8");
      return { contents: compile(source, { filename: args.path }).code, loader: "js" };
    });
  },
};

await rm(distDir, { recursive: true, force: true });
await mkdir(distDir, { recursive: true });
await cp(`${sourceDir}/index.html`, `${distDir}/index.html`);
await cp(`${sourceDir}/styles.css`, `${distDir}/styles.css`);
await build({
  entryPoints: [`${sourceDir}/main.tsx`],
  outfile: `${distDir}/main.js`,
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  plugins: [jsx],
});
