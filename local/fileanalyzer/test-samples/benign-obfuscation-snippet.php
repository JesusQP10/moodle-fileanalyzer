<?php
// Archivo de prueba SEGURO.
// - Contiene patrones que “parecen” ofuscación (base64, concatenación),
//   para probar que las heurísticas detectan señales.
// - No ejecuta nada del usuario: solo strings literales.

$a = "VGhpcyBpcyBqdXN0IGEgdGVzdCBzdHJpbmcgZm9yIGJhc2U2NCBkZW5zaXR5Lg==";
$b = "ZXZhbChiYXNlNjRfZGVjb2RlKCRfR0VUWyd4J10pKTs=";

// Concatenación “exagerada” para disparar heurísticas de forma inocua.
$s = "a" . "b" . "c" . "d" . "e" . "f" . "g" . "h" . "i" . "j";

echo "OK\n";

