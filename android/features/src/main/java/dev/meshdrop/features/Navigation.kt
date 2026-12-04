package dev.meshdrop.features

import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.SwapVert
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument

object Routes {
    const val ONBOARDING = "onboarding"
    const val HOME = "home"
    const val DEVICES = "devices"
    const val DEVICE = "device/{id}"
    const val PAIR_SHOW = "pair/show"
    const val PAIR_SCAN = "pair/scan"
    const val SEND = "send?peer={peer}"
    const val TRANSFERS = "transfers"
    const val OFFER = "offer/{requestId}"
    const val HISTORY = "history"
    const val SETTINGS = "settings"

    fun device(id: String) = "device/$id"
    fun send(peer: String? = null) = if (peer == null) "send" else "send?peer=$peer"
    fun offer(requestId: ULong) = "offer/$requestId"
}

private data class Tab(val route: String, val label: String, val icon: ImageVector)

private val tabs = listOf(
    Tab(Routes.HOME, "Home", Icons.Filled.Home),
    Tab(Routes.DEVICES, "Devices", Icons.Filled.Devices),
    Tab(Routes.TRANSFERS, "Transfers", Icons.Filled.SwapVert),
    Tab(Routes.HISTORY, "History", Icons.Filled.History),
)

/** Root of the UI. [deepLink] (e.g. `offer/12` from a notification) is opened once. */
@Composable
fun MeshDropApp(onboarded: Boolean, deepLink: String?, onDeepLinkHandled: () -> Unit) {
    val nav = rememberNavController()
    val graph = LocalAppGraph.current
    val snackbar = remember { SnackbarHostState() }
    val backStack by nav.currentBackStackEntryAsState()
    val route = backStack?.destination?.route
    val shared by ShareInbox.pending.collectAsStateWithLifecycle()

    LaunchedEffect(Unit) { graph.coordinator.notices.collect { snackbar.showSnackbar(it.text) } }
    LaunchedEffect(deepLink, onboarded) {
        if (onboarded && deepLink != null) {
            nav.navigate(deepLink)
            onDeepLinkHandled()
        }
    }
    LaunchedEffect(shared, onboarded) {
        if (onboarded && shared.isNotEmpty() && route?.startsWith("send") != true) nav.navigate(Routes.send())
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            if (tabs.any { it.route == route }) {
                NavigationBar {
                    tabs.forEach { tab ->
                        NavigationBarItem(
                            selected = route == tab.route,
                            onClick = { nav.navigateTab(tab.route) },
                            icon = { Icon(tab.icon, contentDescription = null) },
                            label = { Text(tab.label) },
                        )
                    }
                }
            }
        },
    ) { padding ->
        NavHost(nav, startDestination = if (onboarded) Routes.HOME else Routes.ONBOARDING, modifier = Modifier.padding(padding)) {
            composable(Routes.ONBOARDING) {
                OnboardingScreen(onDone = { nav.navigate(Routes.HOME) { popUpTo(Routes.ONBOARDING) { inclusive = true } } })
            }
            composable(Routes.HOME) { HomeScreen(nav) }
            composable(Routes.DEVICES) { DevicesScreen(nav) }
            composable(Routes.DEVICE, arguments = listOf(navArgument("id") { type = NavType.StringType })) {
                DeviceDetailScreen(it.arguments?.getString("id").orEmpty(), nav)
            }
            composable(Routes.PAIR_SHOW) { PairShowScreen(onBack = { nav.popBackStack() }) }
            composable(Routes.PAIR_SCAN) { PairScanScreen(onBack = { nav.popBackStack() }) }
            composable(
                Routes.SEND,
                arguments = listOf(navArgument("peer") { type = NavType.StringType; nullable = true; defaultValue = null }),
            ) {
                SendScreen(it.arguments?.getString("peer"), onBack = { nav.popBackStack() }, onSent = { nav.navigateTab(Routes.TRANSFERS) })
            }
            composable(Routes.TRANSFERS) { TransfersScreen() }
            composable(Routes.OFFER, arguments = listOf(navArgument("requestId") { type = NavType.StringType })) {
                OfferScreen(it.arguments?.getString("requestId")?.toULongOrNull(), onBack = { nav.popBackStack() })
            }
            composable(Routes.HISTORY) { HistoryScreen() }
            composable(Routes.SETTINGS) { SettingsScreen(onBack = { nav.popBackStack() }) }
        }
    }
}

fun NavHostController.navigateTab(route: String) = navigate(route) {
    popUpTo(graph.findStartDestination().id) { saveState = true }
    launchSingleTop = true
    restoreState = true
}
