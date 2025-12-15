
<?php
ini_set('display_errors', 1);
error_reporting(E_ALL);

$name = '';
$email = '';
$errors = [
    'name' => '',
    'email' => '',
    'password' => '',
    'confirm_password' => '',
    'general' => ''
];
$successMessage = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $name = trim($_POST['name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $confirm = $_POST['confirm_password'] ?? '';

    // --- Validation ---
    if ($name === '') {
        $errors['name'] = 'Name is required.';
    } elseif (mb_strlen($name) < 2) {
        $errors['name'] = 'Name must be at least 2 characters.';
    }

    if ($email === '') {
        $errors['email'] = 'Email is required.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = 'Invalid email format.';
    }

    if ($password === '') {
        $errors['password'] = 'Password is required.';
    } elseif (strlen($password) < 8) {
        $errors['password'] = 'Password must be at least 8 characters.';
    } elseif (!preg_match('/\d/', $password)) {
        $errors['password'] = 'Password must include at least one number.';
    } elseif (!preg_match('/[\W_]/', $password)) {
        $errors['password'] = 'Password must include at least one special character.';
    }

    if ($confirm === '') {
        $errors['confirm_password'] = 'Please confirm your password.';
    } elseif ($confirm !== $password) {
        $errors['confirm_password'] = 'Passwords do not match.';
    }

    $hasErrors = implode('', $errors) !== '';

    if (!$hasErrors) {
        $file = __DIR__ . "/users.json"; // safer absolute path

        // Ensure file exists
        if (!file_exists($file)) {
            if (@file_put_contents($file, json_encode([])) === false) {
                $errors['general'] = "Could not create users.json. Check directory permissions.";
            }
        }

        if ($errors['general'] === '') {
            $json = @file_get_contents($file);
            if ($json === false) {
                $errors['general'] = 'Could not read users.json. Path: ' . realpath($file);
            } else {
                $users = json_decode($json, true);
                if (!is_array($users)) {
                    $users = [];
                }

              
                foreach ($users as $u) {
    if (isset($u['email']) && strcasecmp($u['email'], $email) === 0) {
        $errors['email'] = 'Email already registered.';
        break;
    }
}


                if ($errors['email'] === '') {
                    $hashed = password_hash($password, PASSWORD_DEFAULT);
                    $newUser = [
                        'name' => $name,
                        'email' => $email,
                        'password' => $hashed,
                        'created_at' => date('c')
                    ];

                    $users[] = $newUser;

                    $encoded = json_encode($users, JSON_PRETTY_PRINT);
                    if ($encoded === false) {
                        $errors['general'] = 'Failed to encode JSON.';
                    } else {
                        // Check writability before writing
                        if (!is_writable($file)) {
                            $errors['general'] = "users.json is not writable. Path: " . realpath($file);
                        } else {
                            $bytes = @file_put_contents($file, $encoded);
                            if ($bytes === false) {
                                $lastError = error_get_last();
                                $errors['general'] = 'Failed to write users.json. Reason: ' .
                                    ($lastError['message'] ?? 'Unknown error');
                            } else {
                                $successMessage = 'Registration successful!';
                                $name = '';
                                $email = '';
                            }
                        }
                    }
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>User Registration</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <h1>User Registration</h1>

  <?php if ($successMessage): ?>
    <div class="success"><?= htmlspecialchars($successMessage, ENT_QUOTES, 'UTF-8'); ?></div>
  <?php endif; ?>

  <?php if ($errors['general']): ?>
    <div class="error"><?= htmlspecialchars($errors['general'], ENT_QUOTES, 'UTF-8'); ?></div>
  <?php endif; ?>

  <form action="registration.php" method="post" novalidate>
    <label>
      Name:
      <input type="text" name="name" value="<?= htmlspecialchars($name, ENT_QUOTES, 'UTF-8'); ?>">
      <span class="error"><?= htmlspecialchars($errors['name'], ENT_QUOTES, 'UTF-8'); ?></span>
    </label>

    <label>
      Email:
      <input type="email" name="email" value="<?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8'); ?>">
      <span class="error"><?= htmlspecialchars($errors['email'], ENT_QUOTES, 'UTF-8'); ?></span>
    </label>

    <label>
      Password:
      <input type="password" name="password">
      
    </label>

    <label>
      Confirm password:
      <input type="password" name="confirm_password">
      <span class="error"><?= htmlspecialchars($errors['confirm_password'], ENT_QUOTES, 'UTF-8'); ?></span>
    </label>

    <button type="submit">Register</button>
  </form>
</body>
</html>
