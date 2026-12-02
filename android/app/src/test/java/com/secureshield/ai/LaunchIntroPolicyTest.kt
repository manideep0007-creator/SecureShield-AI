package com.secureshield.ai

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class LaunchIntroPolicyTest {

    @Test
    fun shouldPlay_onlyOnColdLaunchWithAnimatorsEnabled() {
        assertTrue(
            LaunchIntroPolicy.shouldPlay(
                hasSavedInstanceState = false,
                alreadyPlayedInProcess = false,
                animatorsEnabled = true
            )
        )
        assertFalse(
            LaunchIntroPolicy.shouldPlay(
                hasSavedInstanceState = true,
                alreadyPlayedInProcess = false,
                animatorsEnabled = true
            )
        )
        assertFalse(
            LaunchIntroPolicy.shouldPlay(
                hasSavedInstanceState = false,
                alreadyPlayedInProcess = true,
                animatorsEnabled = true
            )
        )
        assertFalse(
            LaunchIntroPolicy.shouldPlay(
                hasSavedInstanceState = false,
                alreadyPlayedInProcess = false,
                animatorsEnabled = false
            )
        )
    }

    @Test
    fun brandEmblemAndLauncherResources_resolveCleanly() {
        val context: Context = ApplicationProvider.getApplicationContext()
        val res = context.resources
        val pkg = context.packageName

        assertTrue(res.getIdentifier("ic_secureshield_emblem", "drawable", pkg) != 0)
        assertTrue(res.getIdentifier("ic_launcher_foreground", "drawable", pkg) != 0)
        assertTrue(res.getIdentifier("ic_launcher_background", "drawable", pkg) != 0)
        assertTrue(res.getIdentifier("bg_shield_ring", "drawable", pkg) != 0)
        assertTrue(res.getIdentifier("ic_launcher", "mipmap", pkg) != 0)
        assertTrue(res.getIdentifier("ic_launcher_round", "mipmap", pkg) != 0)
    }
}
