# Bundled OCR engine

Veridict reads scanned documents on the user's device with a bundled copy of
Tesseract.js 5.1.1 / tesseract.js-core 5.1.0 (Apache License 2.0, see
LICENSE-tesseract.txt) and the English `4.0.0_best_int` traineddata
(eng.traineddata.gz, stored base64 in eng-data.b64 so it can be served as a
static text asset; SHA-256 of the .gz: 45b4cb346724ac1774f1c36f42f182b887bcdb28ebe63e6fff90ac41f3fcff91).

The engine files are loaded from this site only when a scan/photo needs
reading. Document images are processed in a local web worker and are never
uploaded. No third-party CDN is contacted.
