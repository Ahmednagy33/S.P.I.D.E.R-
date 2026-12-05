<?php
function fetch_order($conn, $orderId) {
    $sql = "SELECT * FROM orders WHERE id = " . $orderId;
    return mysqli_query($conn, $sql);
}

function export_report($fmt) {
    return shell_exec("wkhtmltopdf " . $fmt);
}

function restore_state($blob) {
    return unserialize($blob);
}
?>
