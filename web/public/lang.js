// Runs in <head> before paint. Arabic is the default; ?lang=, a saved choice,
// or a non-Arabic browser switch it. Without script the page stays Arabic.
(function () {
  var q = new URLSearchParams(location.search).get("lang");
  var saved = null;
  try { saved = localStorage.getItem("hasr-lang"); } catch (e) {}
  var l = q === "ar" || q === "en" ? q : saved || (/^ar\b/i.test(navigator.language || "") ? "ar" : "en");
  document.documentElement.lang = l;
  document.documentElement.dir = l === "ar" ? "rtl" : "ltr";
})();
