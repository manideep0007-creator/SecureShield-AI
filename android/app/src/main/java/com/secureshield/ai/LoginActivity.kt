package com.secureshield.ai

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.Patterns
import android.view.View
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.google.android.gms.auth.api.signin.GoogleSignInAccount
import com.google.android.gms.auth.api.signin.GoogleSignInOptions
import com.google.android.gms.auth.api.signin.GoogleSignInStatusCodes
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.gson.Gson
import com.google.gson.JsonObject
import com.secureshield.ai.auth.GoogleAuthRequest
import com.secureshield.ai.auth.LoginRequest
import com.secureshield.ai.auth.RegisterRequest
import com.secureshield.ai.auth.UserSessionManager
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.network.ServerSettings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class LoginActivity : AppCompatActivity() {

    private var isSignUpMode = false
    private var isPasswordVisible = false
    private var isConfirmPasswordVisible = false
    private var isGoogleSignInInFlight = false

    private lateinit var textAuthTitle: TextView
    private lateinit var textAuthSubtitle: TextView
    private lateinit var tabSignIn: TextView
    private lateinit var tabSignUp: TextView
    private lateinit var layoutNameContainer: LinearLayout
    private lateinit var layoutAuthStatus: LinearLayout
    private lateinit var textAuthStatus: TextView
    private lateinit var imgAuthStatusIcon: ImageView
    private lateinit var textAutoCreateHint: TextView

    private lateinit var editFullName: EditText
    private lateinit var editEmail: EditText
    private lateinit var editPassword: EditText
    private lateinit var btnTogglePassword: ImageView
    private lateinit var layoutRegisterStrength: LinearLayout
    private lateinit var strengthBars: List<View>
    private lateinit var textPasswordStrengthHint: TextView
    private lateinit var layoutConfirmPasswordContainer: LinearLayout
    private lateinit var editConfirmPassword: EditText
    private lateinit var btnToggleConfirmPassword: ImageView
    private lateinit var layoutRememberForgot: LinearLayout
    private lateinit var checkboxRememberMe: CheckBox
    private lateinit var textForgotPassword: TextView
    private lateinit var layoutTermsContainer: LinearLayout
    private lateinit var checkboxTerms: CheckBox
    private lateinit var layoutSessionProtectedRow: View
    private lateinit var btnSubmitAuth: MaterialButton
    private lateinit var progressAuth: ProgressBar
    private lateinit var btnGoogleSignIn: View
    private lateinit var btnBiometricLogin: View

    private val googleSignInLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            isGoogleSignInInFlight = false
            setLoading(false)
            val task = GoogleSignIn.getSignedInAccountFromIntent(result.data)
            try {
                val account: GoogleSignInAccount = task.getResult(ApiException::class.java)
                val idToken = account.idToken
                if (idToken.isNullOrBlank()) {
                    showStatusMessage(
                        "Google sign-in is temporarily unavailable. Please sign in with Email & Password.",
                        isError = true
                    )
                    return@registerForActivityResult
                }
                executeGoogleAuth(account.email ?: "", account.displayName ?: "", idToken)
            } catch (e: ApiException) {
                val mapped = com.secureshield.ai.auth.GoogleAuthHelper.mapGoogleSignInError(
                    statusCode = e.statusCode,
                    isDebugBuild = BuildConfig.DEBUG,
                    packageName = packageName,
                    sha1 = if (BuildConfig.DEBUG) getAppSha1Fingerprint() else null
                )
                if (mapped.debugDiagnostic != null) {
                    android.util.Log.w("LoginActivity", mapped.debugDiagnostic)
                }
                if (mapped.isError) {
                    showStatusMessage(mapped.userMessage, isError = true)
                } else {
                    hideStatusMessage()
                }
            } catch (_: Exception) {
                showStatusMessage("Google sign-in is temporarily unavailable.", isError = true)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Initialize server settings (URL & pre-shared API keys)
        ServerSettings.init(this)

        // If already logged in, skip to MainActivity directly
        if (UserSessionManager.isLoggedIn(this)) {
            navigateToMain()
            return
        }

        setContentView(R.layout.activity_login)

        textAuthTitle = findViewById(R.id.text_auth_title)
        textAuthSubtitle = findViewById(R.id.text_auth_subtitle)
        tabSignIn = findViewById(R.id.tab_sign_in)
        tabSignUp = findViewById(R.id.tab_sign_up)
        layoutNameContainer = findViewById(R.id.layout_name_container)
        layoutAuthStatus = findViewById(R.id.layout_auth_status)
        textAuthStatus = findViewById(R.id.text_auth_status)
        imgAuthStatusIcon = findViewById(R.id.img_auth_status_icon)
        textAutoCreateHint = findViewById(R.id.text_auto_create_hint)

        editFullName = findViewById(R.id.edit_full_name)
        editEmail = findViewById(R.id.edit_email)
        editPassword = findViewById(R.id.edit_password)
        btnTogglePassword = findViewById(R.id.btn_toggle_password)
        layoutRegisterStrength = findViewById(R.id.layout_register_strength)
        strengthBars = listOf(
            findViewById(R.id.strength_bar_1),
            findViewById(R.id.strength_bar_2),
            findViewById(R.id.strength_bar_3),
            findViewById(R.id.strength_bar_4)
        )
        textPasswordStrengthHint = findViewById(R.id.text_password_strength_hint)
        layoutConfirmPasswordContainer = findViewById(R.id.layout_confirm_password_container)
        editConfirmPassword = findViewById(R.id.edit_confirm_password)
        btnToggleConfirmPassword = findViewById(R.id.btn_toggle_confirm_password)
        layoutRememberForgot = findViewById(R.id.layout_remember_forgot)
        checkboxRememberMe = findViewById(R.id.checkbox_remember_me)
        textForgotPassword = findViewById(R.id.text_forgot_password)
        layoutTermsContainer = findViewById(R.id.layout_terms_container)
        checkboxTerms = findViewById(R.id.checkbox_terms)
        layoutSessionProtectedRow = findViewById(R.id.layout_session_protected_row)
        btnSubmitAuth = findViewById(R.id.btn_submit_auth)
        progressAuth = findViewById(R.id.progress_auth)
        btnGoogleSignIn = findViewById(R.id.btn_google_sign_in)
        btnBiometricLogin = findViewById(R.id.btn_biometric_login)

        // Pre-fill previously remembered email if present
        val savedEmail = UserSessionManager.getUserEmail(this)
        if (savedEmail.isNotBlank()) {
            editEmail.setText(savedEmail)
            checkboxRememberMe.isChecked = true
        }

        setupTabs()
        setupPasswordToggle()
        setupPasswordStrengthMeter()
        setupForgotPassword()
        setupAuthSubmission()
        setupGoogleSignIn()
        setupBiometricUnlock()
        updateTabUi()
    }

    private fun setupTabs() {
        tabSignIn.setOnClickListener {
            if (isSignUpMode) {
                isSignUpMode = false
                updateTabUi()
            }
        }

        tabSignUp.setOnClickListener {
            if (!isSignUpMode) {
                isSignUpMode = true
                updateTabUi()
            }
        }

        textAutoCreateHint.setOnClickListener {
            isSignUpMode = !isSignUpMode
            updateTabUi()
        }

        layoutAuthStatus.setOnClickListener {
            if (!isSignUpMode) {
                isSignUpMode = true
                updateTabUi()
            }
        }
    }

    private fun updateTabUi() {
        hideStatusMessage()
        val cyan = Color.parseColor("#00D8F6")
        val muted = Color.parseColor("#8B9BB0")
        if (isSignUpMode) {
            textAuthTitle.text = "Create Account"
            textAuthSubtitle.text = "Provision your protected analyst workspace."

            tabSignUp.setBackgroundResource(R.drawable.bg_login_tab_active)
            tabSignUp.setTextColor(cyan)

            tabSignIn.setBackgroundResource(android.R.color.transparent)
            tabSignIn.setTextColor(muted)

            layoutNameContainer.visibility = View.VISIBLE
            layoutRegisterStrength.visibility = View.VISIBLE
            layoutConfirmPasswordContainer.visibility = View.VISIBLE
            layoutTermsContainer.visibility = View.VISIBLE
            layoutRememberForgot.visibility = View.GONE
            btnBiometricLogin.visibility = View.GONE
            layoutSessionProtectedRow.visibility = View.GONE
            textAutoCreateHint.visibility = View.VISIBLE
            textAutoCreateHint.text = "Already have an account? Sign In"
            editPassword.hint = "Create a strong password"
            btnSubmitAuth.text = "Create Secure Account"
            updatePasswordStrength(editPassword.text?.toString().orEmpty())
        } else {
            textAuthTitle.text = "Welcome Back"
            textAuthSubtitle.text = "Secure your digital world."

            tabSignIn.setBackgroundResource(R.drawable.bg_login_tab_active)
            tabSignIn.setTextColor(cyan)

            tabSignUp.setBackgroundResource(android.R.color.transparent)
            tabSignUp.setTextColor(muted)

            layoutNameContainer.visibility = View.GONE
            layoutRegisterStrength.visibility = View.GONE
            layoutConfirmPasswordContainer.visibility = View.GONE
            layoutTermsContainer.visibility = View.GONE
            layoutRememberForgot.visibility = View.VISIBLE
            btnBiometricLogin.visibility = View.VISIBLE
            layoutSessionProtectedRow.visibility = View.VISIBLE
            textAutoCreateHint.visibility = View.GONE
            editPassword.hint = "Enter your password"
            btnSubmitAuth.text = "Sign In  \u2192"
        }
    }

    private fun setupPasswordToggle() {
        btnTogglePassword.setOnClickListener {
            isPasswordVisible = !isPasswordVisible
            val selection = editPassword.selectionEnd.coerceAtLeast(0)
            editPassword.inputType = if (isPasswordVisible) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
            editPassword.setSelection(selection)
        }
        btnToggleConfirmPassword.setOnClickListener {
            isConfirmPasswordVisible = !isConfirmPasswordVisible
            val selection = editConfirmPassword.selectionEnd.coerceAtLeast(0)
            editConfirmPassword.inputType = if (isConfirmPasswordVisible) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
            editConfirmPassword.setSelection(selection)
        }
    }

    private fun setupPasswordStrengthMeter() {
        editPassword.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                if (isSignUpMode) {
                    updatePasswordStrength(s?.toString().orEmpty())
                }
            }
            override fun afterTextChanged(s: Editable?) {}
        })
    }

    private fun updatePasswordStrength(password: String) {
        var score = 0
        if (password.length >= 8) score++
        if (password.any(Char::isUpperCase) && password.any(Char::isLowerCase)) score++
        if (password.any(Char::isDigit)) score++
        if (password.any { !it.isLetterOrDigit() }) score++

        val activeColor = when (score) {
            0 -> Color.parseColor("#1D2B3A")
            1 -> Color.parseColor("#F87171")
            2 -> Color.parseColor("#FBBF24")
            3 -> Color.parseColor("#00D8F6")
            else -> Color.parseColor("#34D399")
        }
        val inactiveColor = Color.parseColor("#1D2B3A")
        strengthBars.forEachIndexed { index, bar ->
            bar.setBackgroundColor(if (index < score) activeColor else inactiveColor)
        }
        textPasswordStrengthHint.text = when {
            password.isEmpty() -> "Enter 8+ chars"
            password.length < 6 -> "Min 6 chars"
            score <= 1 -> "Weak"
            score == 2 -> "Fair"
            score == 3 -> "Strong"
            else -> "Very strong"
        }
        textPasswordStrengthHint.setTextColor(
            if (password.isEmpty()) Color.parseColor("#8B9BB0") else activeColor
        )
    }

    private fun setupForgotPassword() {
        textForgotPassword.setOnClickListener {
            androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Password Recovery")
                .setMessage("Use 'Continue with Google' for instant passwordless access, or contact your SecureShield AI administrator to reset your workspace password.")
                .setPositiveButton("OK", null)
                .show()
        }
    }

    private fun setupAuthSubmission() {
        btnSubmitAuth.setOnClickListener {
            val email = editEmail.text.toString().trim()
            val password = editPassword.text.toString().trim()
            val fullName = editFullName.text.toString().trim()

            if (email.isEmpty() || !Patterns.EMAIL_ADDRESS.matcher(email).matches()) {
                showStatusMessage("Please enter a valid email address.", isError = true)
                editEmail.requestFocus()
                return@setOnClickListener
            }

            if (password.length < 6) {
                showStatusMessage("Password must be at least 6 characters.", isError = true)
                editPassword.requestFocus()
                return@setOnClickListener
            }

            if (isSignUpMode) {
                val confirmPassword = editConfirmPassword.text.toString().trim()
                if (confirmPassword != password) {
                    showStatusMessage("Passwords do not match.", isError = true)
                    editConfirmPassword.requestFocus()
                    return@setOnClickListener
                }
                if (!checkboxTerms.isChecked) {
                    showStatusMessage("Please agree to the Terms & Conditions and Security Policy.", isError = true)
                    return@setOnClickListener
                }
                executeRegister(email, password, fullName)
            } else {
                executeLogin(email, password, fullName)
            }
        }
    }

    private fun executeLogin(email: String, password: String, fullName: String) {
        setLoading(true)
        hideStatusMessage()

        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val response = ApiClient.api.login(
                    LoginRequest(email = email, password = password, full_name = fullName)
                )

                withContext(Dispatchers.Main) {
                    setLoading(false)
                    if (response.isSuccessful && response.body() != null) {
                        val auth = response.body()!!
                        UserSessionManager.saveSession(this@LoginActivity, auth)
                        Toast.makeText(this@LoginActivity, "Authenticated. Loading private vault...", Toast.LENGTH_SHORT).show()
                        navigateToMain()
                    } else {
                        val errorJson = response.errorBody()?.string() ?: ""
                        val parsedMessage = parseErrorMessage(errorJson, "Invalid credentials or account not found. Tap REGISTER above to create your account.")
                        showStatusMessage(parsedMessage, isError = true)
                    }
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    setLoading(false)
                    showStatusMessage("Connection to defense server failed: ${e.localizedMessage}", isError = true)
                }
            }
        }
    }

    private fun executeRegister(email: String, password: String, fullName: String) {
        setLoading(true)
        hideStatusMessage()

        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val response = ApiClient.api.register(
                    RegisterRequest(email = email, password = password, full_name = fullName)
                )

                withContext(Dispatchers.Main) {
                    setLoading(false)
                    if (response.isSuccessful && response.body() != null) {
                        val auth = response.body()!!
                        UserSessionManager.saveSession(this@LoginActivity, auth)
                        Toast.makeText(
                            this@LoginActivity,
                            "Secure account created! Threat vault initialized.",
                            Toast.LENGTH_LONG
                        ).show()
                        navigateToMain()
                    } else if (response.code() == 409) {
                        // Crucial Requirement: "when a user clicks sign up and entered details which he is already registere then app should say user already existed like that."
                        val errorJson = response.errorBody()?.string() ?: ""
                        val msg = parseErrorMessage(
                            errorJson,
                            "User already exists. Please sign in or use Google."
                        )
                        showStatusMessage(msg, isError = true)
                    } else {
                        val errorJson = response.errorBody()?.string() ?: ""
                        val msg = parseErrorMessage(errorJson, "Registration could not be completed.")
                        showStatusMessage(msg, isError = true)
                    }
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    setLoading(false)
                    showStatusMessage("Registration error: ${e.localizedMessage}", isError = true)
                }
            }
        }
    }

    private fun setupGoogleSignIn() {
        val stringResClientId = runCatching {
            val resId = resources.getIdentifier("default_web_client_id", "string", packageName)
            if (resId != 0) getString(resId) else null
        }.getOrNull()

        val webClientId = com.secureshield.ai.auth.GoogleAuthHelper.resolveWebClientId(
            buildConfigClientId = BuildConfig.GOOGLE_WEB_CLIENT_ID,
            stringResClientId = stringResClientId
        )

        val googleClient = webClientId?.let { clientId ->
            val gso = GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
                .requestEmail()
                .requestProfile()
                .requestIdToken(clientId)
                .build()
            GoogleSignIn.getClient(this, gso)
        }

        btnGoogleSignIn.setOnClickListener {
            if (isGoogleSignInInFlight) return@setOnClickListener
            hideStatusMessage()
            if (googleClient == null) {
                showStatusMessage(
                    "Google sign-in is temporarily unavailable. Please sign in with Email & Password.",
                    isError = true
                )
                return@setOnClickListener
            }
            isGoogleSignInInFlight = true
            setLoading(true)
            try {
                googleSignInLauncher.launch(googleClient.signInIntent)
            } catch (_: Exception) {
                isGoogleSignInInFlight = false
                setLoading(false)
                showStatusMessage("Google sign-in is temporarily unavailable.", isError = true)
            }
        }
    }

    private fun setupBiometricUnlock() {
        val executor = ContextCompat.getMainExecutor(this)
        var pendingWrapper: UserSessionManager.BiometricCipherWrapper? = null

        val biometricPrompt = BiometricPrompt(this, executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    pendingWrapper = null
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED && errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON) {
                        showStatusMessage("Biometric unlock: $errString", isError = true)
                    }
                }

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    val wrapper = pendingWrapper
                    pendingWrapper = null

                    // Strict cryptographic enforcement: Require authenticated cipher from CryptoObject
                    val authenticatedCipher = result.cryptoObject?.cipher
                    if (wrapper == null || authenticatedCipher == null) {
                        showStatusMessage("Biometric authentication lacked required cryptographic proof. Please sign in with your password.", isError = true)
                        return
                    }

                    val decryptedToken = UserSessionManager.completeBiometricDecryption(
                        this@LoginActivity,
                        authenticatedCipher,
                        wrapper.cipherText
                    )
                    if (!decryptedToken.isNullOrBlank()) {
                        Toast.makeText(this@LoginActivity, "Biometric verified. Unlocking vault...", Toast.LENGTH_SHORT).show()
                        navigateToMain()
                    } else {
                        showStatusMessage("Cryptographic session decryption failed. Key may have been invalidated. Please sign in with your password.", isError = true)
                    }
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    showStatusMessage("Biometric not recognized. Please try again.", isError = true)
                }
            })

        btnBiometricLogin.setOnClickListener {
            hideStatusMessage()
            val biometricManager = BiometricManager.from(this)
            val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or 
                                 BiometricManager.Authenticators.BIOMETRIC_WEAK or 
                                 BiometricManager.Authenticators.DEVICE_CREDENTIAL

            when (biometricManager.canAuthenticate(authenticators)) {
                BiometricManager.BIOMETRIC_SUCCESS -> {
                    // Session check: A user must have an existing session to unlock via biometrics
                    if (!UserSessionManager.isLoggedIn(this)) {
                        showStatusMessage("No active session found. Please sign in with email and password to initialize your account.", isError = false)
                        return@setOnClickListener
                    }

                    // Cryptographic Keystore key check: Must prepare authenticated decryption cipher
                    val wrapper = UserSessionManager.createBiometricDecryptCipher(this)
                    if (wrapper == null) {
                        showStatusMessage("Session key invalidated or unavailable. Please enter your password to re-authenticate.", isError = true)
                        return@setOnClickListener
                    }

                    val promptInfo = BiometricPrompt.PromptInfo.Builder()
                        .setTitle("Touch / Face ID Unlock")
                        .setSubtitle("Confirm your biometric credentials to decrypt your session")
                        .setAllowedAuthenticators(authenticators)
                        .build()

                    pendingWrapper = wrapper
                    try {
                        // Strict requirement: Never fall back to unauthenticated prompt without CryptoObject
                        biometricPrompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(wrapper.cipher))
                    } catch (e: Exception) {
                        pendingWrapper = null
                        showStatusMessage("Biometric cryptographic hardware initialization failed. Please enter your password to sign in.", isError = true)
                    }
                }
                BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> {
                    showStatusMessage("No biometric sensor detected on this device.", isError = true)
                }
                BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> {
                    showStatusMessage("Biometric sensor is currently busy or unavailable.", isError = true)
                }
                BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
                    showStatusMessage("No fingerprint or face registered. Please enroll one in Android Settings.", isError = true)
                }
                else -> {
                    showStatusMessage("Biometric authentication is not supported or enabled on this device.", isError = true)
                }
            }
        }
    }

    private fun executeGoogleAuth(email: String, fullName: String, idToken: String?) {
        setLoading(true)
        hideStatusMessage()

        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val response = ApiClient.api.googleAuth(
                    GoogleAuthRequest(email = email, full_name = fullName, id_token = idToken)
                )

                withContext(Dispatchers.Main) {
                    setLoading(false)
                    if (response.isSuccessful && response.body() != null) {
                        val auth = response.body()!!
                        UserSessionManager.saveSession(this@LoginActivity, auth)
                        val msg = com.secureshield.ai.auth.GoogleAuthHelper.mapSuccessMessage(auth.status)
                        Toast.makeText(this@LoginActivity, msg, Toast.LENGTH_SHORT).show()
                        navigateToMain()
                    } else {
                        val errorJson = response.errorBody()?.string() ?: ""
                        val msg = parseErrorMessage(errorJson, "Google sign-in is temporarily unavailable.")
                        showStatusMessage(msg, isError = true)
                    }
                }
            } catch (_: Exception) {
                withContext(Dispatchers.Main) {
                    setLoading(false)
                    showStatusMessage(
                        com.secureshield.ai.auth.GoogleAuthHelper.mapNetworkExceptionMessage(),
                        isError = true
                    )
                }
            }
        }
    }

    private fun showStatusMessage(message: String, isError: Boolean) {
        layoutAuthStatus.visibility = View.VISIBLE
        textAuthStatus.text = message
        if (isError) {
            imgAuthStatusIcon.setImageResource(R.drawable.ic_shield_alert)
            imgAuthStatusIcon.setColorFilter(ContextCompat.getColor(this, R.color.risk_high))
            textAuthStatus.setTextColor(ContextCompat.getColor(this, R.color.risk_high))
        } else {
            imgAuthStatusIcon.setImageResource(R.drawable.ic_shield_protected)
            imgAuthStatusIcon.setColorFilter(ContextCompat.getColor(this, R.color.cyber_cyan))
            textAuthStatus.setTextColor(ContextCompat.getColor(this, R.color.cyber_cyan))
        }
    }

    private fun hideStatusMessage() {
        layoutAuthStatus.visibility = View.GONE
    }

    private fun setLoading(loading: Boolean) {
        btnSubmitAuth.isEnabled = !loading
        btnGoogleSignIn.isEnabled = !loading
        progressAuth.visibility = if (loading) View.VISIBLE else View.GONE
    }

    private fun parseErrorMessage(errorBody: String, defaultMessage: String): String {
        return try {
            val json = Gson().fromJson(errorBody, JsonObject::class.java)
            if (json.has("detail")) {
                val detail = json.get("detail")
                if (detail.isJsonObject && detail.asJsonObject.has("message")) {
                    detail.asJsonObject.get("message").asString
                } else if (detail.isJsonPrimitive) {
                    detail.asString
                } else {
                    defaultMessage
                }
            } else {
                defaultMessage
            }
        } catch (_: Exception) {
            defaultMessage
        }
    }

    private fun getAppSha1Fingerprint(): String {
        return try {
            val packageInfo = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                packageManager.getPackageInfo(packageName, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, android.content.pm.PackageManager.GET_SIGNATURES)
            }
            val signatures = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                packageInfo.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                packageInfo.signatures
            }
            val cert = signatures?.firstOrNull()?.toByteArray() ?: return "unavailable"
            val md = java.security.MessageDigest.getInstance("SHA-1")
            val digest = md.digest(cert)
            digest.joinToString(":") { "%02X".format(it) }
        } catch (_: Exception) {
            "unavailable"
        }
    }

    private fun navigateToMain() {
        val intent = Intent(this, MainActivity::class.java)
        intent.flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
        startActivity(intent)
        finish()
    }
}
