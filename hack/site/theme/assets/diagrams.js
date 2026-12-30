/* Draws the ```mermaid blocks. Mermaid is served by the site itself (hack/site.sh puts it there). It is large, so it is fetched only
   when a diagram of the page comes into view (or the page is printed); until then the block shows its source. A diagram is drawn
   again when the reader switches between light and dark. */
(function () {
  var base = document.currentScript.src.replace(/[^/]*$/, "");
  var diagrams = [];
  var drawn = 0;
  var asked = false;

  function theme() {
    return document.body.getAttribute("data-md-color-scheme") === "slate" ? "dark" : "default";
  }

  function draw() {
    var variables = { fontSize: "14px" };
    // The dark theme's own label on an arrow is below a contrast of 4.5 to 1.
    if (theme() === "dark") variables.edgeLabelBackground = "#3a3a3a";
    window.mermaid.initialize({
      startOnLoad: false,
      securityLevel: "strict",
      theme: theme(),
      themeVariables: variables,
      flowchart: { useMaxWidth: false, nodeSpacing: 24, rankSpacing: 44, padding: 10 },
      sequence: { useMaxWidth: false, wrap: true, width: 110, actorMargin: 24, messageMargin: 32 }
    });
    diagrams.forEach(function (d) {
      window.mermaid.render("diagram-" + drawn++, d.source).then(function (result) {
        d.box.innerHTML = result.svg;
        if (d.pre.parentNode) d.pre.replaceWith(d.box);
      }).catch(function (err) {
        d.box.classList.add("diagram-failed");
        d.box.textContent = d.source;
        if (d.pre.parentNode) d.pre.replaceWith(d.box);
        console.error("diagram", err);
      });
    });
  }

  function load() {
    if (asked) return;
    asked = true;
    var script = document.createElement("script");
    script.src = base + "mermaid.min.js";
    script.onload = function () {
      draw();
      var last = theme();
      new MutationObserver(function () {
        if (theme() !== last) { last = theme(); draw(); }
      }).observe(document.body, { attributes: true, attributeFilter: ["data-md-color-scheme"] });
    };
    document.head.appendChild(script);
  }

  function start() {
    document.querySelectorAll("pre.diagram-source").forEach(function (pre) {
      var box = document.createElement("div");
      box.className = "diagram";
      box.tabIndex = 0;
      box.setAttribute("role", "group");
      box.setAttribute("aria-label", "Diagram");
      diagrams.push({ pre: pre, box: box, source: pre.textContent });
    });
    if (!diagrams.length) return;
    if (!window.IntersectionObserver) return load();
    var seen = new IntersectionObserver(function (entries) {
      if (entries.some(function (e) { return e.isIntersecting; })) {
        seen.disconnect();
        load();
      }
    });
    diagrams.forEach(function (d) { seen.observe(d.pre); });
    window.addEventListener("beforeprint", load);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
