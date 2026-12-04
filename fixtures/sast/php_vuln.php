<?php
// Sample vulnerable PHP fixture for SAST verification
Route::get("/legacy/diag", function ($host) {
    // Intentional CWE-78 command execution sink
    return shell_exec("traceroute " . $host);
});
