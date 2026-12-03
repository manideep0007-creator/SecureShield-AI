import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.google.gms.google-services")
}

val localProperties = Properties()
val localPropertiesFile = rootProject.file("local.properties")
if (localPropertiesFile.exists()) {
    localProperties.load(localPropertiesFile.inputStream())
}
val defaultDevUrl = "https://secureshield-ai-yzn2.onrender.com/"
val defaultProdUrl = "https://secureshield-ai-yzn2.onrender.com/"

val devBaseUrl = System.getenv("DEV_BASE_URL")
    ?: System.getenv("BASE_URL")
    ?: localProperties.getProperty("BASE_URL")
    ?: defaultProdUrl

val prodBaseUrl = System.getenv("PROD_BASE_URL")
    ?: System.getenv("BASE_URL")
    ?: localProperties.getProperty("PROD_BASE_URL")
    ?: defaultProdUrl

val googleWebClientId = (System.getenv("GOOGLE_WEB_CLIENT_ID")
    ?: localProperties.getProperty("GOOGLE_WEB_CLIENT_ID")
    ?: "").trim()

android {
    namespace = "com.secureshield.ai"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.secureshield.ai"
        minSdk = 24
        targetSdk = 34
        versionCode = 10
        versionName = "1.0.10"
        
        buildConfigField("String", "BASE_URL", "\"${devBaseUrl}\"")
        buildConfigField("String", "GOOGLE_WEB_CLIENT_ID", "\"${googleWebClientId}\"")
    }

    signingConfigs {
        create("release") {
            val releaseKeystorePath = System.getenv("RELEASE_KEYSTORE_PATH")
                ?: localProperties.getProperty("RELEASE_KEYSTORE_PATH")
            val releaseKeystoreFile = releaseKeystorePath?.let { file(it) }

            if (releaseKeystoreFile != null && releaseKeystoreFile.exists()) {
                storeFile = releaseKeystoreFile
                storePassword = System.getenv("RELEASE_STORE_PASSWORD") ?: localProperties.getProperty("RELEASE_STORE_PASSWORD") ?: ""
                keyAlias = System.getenv("RELEASE_KEY_ALIAS") ?: localProperties.getProperty("RELEASE_KEY_ALIAS") ?: ""
                keyPassword = System.getenv("RELEASE_KEY_PASSWORD") ?: localProperties.getProperty("RELEASE_KEY_PASSWORD") ?: ""
                enableV1Signing = true
                enableV2Signing = true
            }
            // Strict security: Never fallback to debug keys in production release builds
        }
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("debug")
            buildConfigField("String", "BASE_URL", "\"${devBaseUrl}\"")
        buildConfigField("String", "GOOGLE_WEB_CLIENT_ID", "\"${googleWebClientId}\"")
        }
        release {
            val releaseConfig = signingConfigs.getByName("release")
            if (releaseConfig.storeFile != null && releaseConfig.storeFile!!.exists()) {
                signingConfig = releaseConfig
            }
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            buildConfigField("String", "BASE_URL", "\"${prodBaseUrl}\"")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        viewBinding = true
        buildConfig = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1,DEPENDENCIES}"
        }
    }
    testOptions {
        unitTests.isIncludeAndroidResources = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("com.google.android.material:material:1.11.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    
    // Networking
    implementation("com.squareup.retrofit2:retrofit:2.9.0")
    implementation("com.squareup.retrofit2:converter-gson:2.9.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.squareup.okio:okio:3.6.0")
    
    // Coroutines & Google Auth
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.7.3")
    implementation("com.google.android.gms:play-services-auth:21.0.0")
    
    // Biometrics (Touch ID / Face ID)
    implementation("androidx.biometric:biometric:1.1.0")
    
    // WorkManager
    implementation("androidx.work:work-runtime-ktx:2.9.0")

    // Google Play In-App Updates
    implementation("com.google.android.play:app-update-ktx:2.1.0")
    
    // Google API Client for Android
    implementation("com.google.api-client:google-api-client-android:2.2.0")
    implementation("com.google.apis:google-api-services-gmail:v1-rev20220404-2.0.0")

    // Firebase Cloud Messaging (data-only push wake-up when Firebase project is configured)
    implementation("com.google.firebase:firebase-messaging:23.4.1")

    // Testing
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.7.3")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
    testImplementation("org.xerial:sqlite-jdbc:3.46.1.0")
    testImplementation("androidx.work:work-testing:2.9.0")
    testImplementation("org.robolectric:robolectric:4.11.1")
    testImplementation("androidx.test.ext:junit-ktx:1.1.5")
    testImplementation("androidx.test:core-ktx:1.5.0")
}

gradle.taskGraph.whenReady {
    val isReleaseBuildRequested = allTasks.any { task ->
        task.name.contains("Release", ignoreCase = true) &&
        !task.name.contains("test", ignoreCase = true) &&
        !task.name.contains("lint", ignoreCase = true)
    }
    if (isReleaseBuildRequested) {
        val releaseConfig = android.signingConfigs.getByName("release")
        val hasValidKeystore = releaseConfig.storeFile != null && releaseConfig.storeFile!!.exists()
        val hasCredentials = !releaseConfig.storePassword.isNullOrBlank() &&
            !releaseConfig.keyAlias.isNullOrBlank() &&
            !releaseConfig.keyPassword.isNullOrBlank()
        if (!hasValidKeystore || !hasCredentials) {
            throw GradleException(
                "RELEASE SIGNING ERROR: Production release builds require a valid release keystore and signing credentials " +
                    "(RELEASE_KEYSTORE_PATH, RELEASE_STORE_PASSWORD, RELEASE_KEY_ALIAS, RELEASE_KEY_PASSWORD). " +
                    "Debug keys cannot be used for production releases."
            )
        }
    }
}
