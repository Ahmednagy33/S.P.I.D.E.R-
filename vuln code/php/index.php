<?php
$db = new SQLite3(':memory:');
$db->exec("CREATE TABLE products(id INTEGER, name TEXT); INSERT INTO products VALUES(1,'Apple'),(2,'Orange');");
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/search' || $path === '/safe') {
 header('Content-Type: application/json');
 if ($path === '/safe') {
  $s=$db->prepare('SELECT * FROM products WHERE name = :q'); $s->bindValue(':q', $_GET['q'] ?? '', SQLITE3_TEXT); $r=$s->execute();
 } else {
  $r=@$db->query("SELECT * FROM products WHERE name = '" . ($_GET['q'] ?? '') . "'");
 }
 if (!$r) {http_response_code(500); echo json_encode(['error'=>'SQLITE_ERROR: '.$db->lastErrorMsg()]); exit;}
 $rows=[]; while($row=$r->fetchArray(SQLITE3_ASSOC)) $rows[]=$row;
 echo json_encode($rows); exit;
}
if ($path === '/echo') {echo '<html><body>'.($_GET['text'] ?? '').'</body></html>'; exit;}
echo '<a href="/search?q=Apple">Search</a> <a href="/safe?q=Apple">Safe search</a> <a href="/echo?text=hello">Echo</a>';
