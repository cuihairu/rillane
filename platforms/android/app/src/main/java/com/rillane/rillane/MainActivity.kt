package com.rillane.rillane

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.Fragment
import com.rillane.rillane.databinding.ActivityMainBinding

/**
 * Main screen (RIL-150): four tabs (home/nodes/connections/settings), Material 3.
 * Hosts the BottomNavigationView + Fragment container; VPN consent dialog, FGS
 * start and POST_NOTIFICATIONS runtime request; the autostart automation entry
 * is kept.
 */
class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding

    private val home = HomeFragment()
    private val nodes = NodesFragment()
    private val connections = ConnectionsFragment()
    private val settings = SettingsFragment()

    private val requestNotifications =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.bottomNav.setOnItemSelectedListener { item ->
            switchTab(item.itemId)
            true
        }
        if (savedInstanceState == null) {
            binding.bottomNav.selectedItemId = R.id.nav_home
        }

        requestNotificationPermissionIfNeeded()

        // Automation entry: `adb shell am start -n com.rillane.rillane/.MainActivity --ez autostart true`
        // goes straight to startVpn() (paired with appops ACTIVATE_VPN allow to skip the
        // dialog — the CI/emulator acceptance path)
        if (intent?.getBooleanExtra("autostart", false) == true) {
            startVpn()
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun switchTab(itemId: Int): Boolean {
        val fragment = when (itemId) {
            R.id.nav_home -> home
            R.id.nav_nodes -> nodes
            R.id.nav_connections -> connections
            R.id.nav_settings -> settings
            else -> return false
        }
        supportFragmentManager.beginTransaction().apply {
            // show/hide keeps each tab's state (switching does not scroll back to the top)
            listOf(home, nodes, connections, settings).forEach { f ->
                if (f.isAdded) hide(f)
            }
            if (fragment.isAdded) {
                show(fragment)
            } else {
                add(R.id.fragment_container, fragment, fragmentTag(itemId))
            }
        }.commit()
        return true
    }

    private fun fragmentTag(itemId: Int): String = when (itemId) {
        R.id.nav_home -> "home"
        R.id.nav_nodes -> "nodes"
        R.id.nav_connections -> "connections"
        else -> "settings"
    }

    /** Jump to a tab from the home quick tools */
    fun showTab(itemId: Int) {
        binding.bottomNav.selectedItemId = itemId
    }

    private fun startVpn() {
        // After the consent dialog is granted once, prepare is always null; CI/automation
        // can use `adb shell appops set com.rillane.rillane ACTIVATE_VPN allow` to skip it
        val consent = VpnService.prepare(this)
        if (consent != null) {
            startActivityForResult(consent, REQUEST_CONSENT)
        } else {
            connectNow()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_CONSENT && resultCode == RESULT_OK) {
            connectNow()
        }
    }

    /** Start the VPN foreground service (shared entry for the HomeFragment button / consent callback) */
    fun connectNow() {
        val intent = Intent(this, RillaneVpnService::class.java)
        // Android 12+ restricts starting foreground services from the background:
        // ContextCompat.startForegroundService keeps it legal while the app is in the
        // foreground (tap/automation triggered)
        androidx.core.content.ContextCompat.startForegroundService(this, intent)
    }

    companion object {
        private const val REQUEST_CONSENT = 1
    }
}
