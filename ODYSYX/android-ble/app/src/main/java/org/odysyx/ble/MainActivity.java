package org.odysyx.ble;

import android.Manifest;
import android.app.Activity;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanResult;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.SparseArray;
import android.view.Gravity;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

public final class MainActivity extends Activity {
    private static final int REQUEST_PERMISSIONS = 41;
    private static final int REQUEST_ENABLE_BT = 42;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Map<String, DeviceRow> devices = new HashMap<>();
    private TextView status;
    private TextView results;
    private EditText filter;
    private Spinner duration;
    private BluetoothAdapter adapter;
    private BluetoothLeScanner scanner;
    private boolean scanning;
    private final Runnable stopTask = this::stopScan;

    private static final class DeviceRow {
        final String address;
        String name;
        int rssi;
        List<UUID> uuids = Collections.emptyList();
        String manufacturer = "-";

        DeviceRow(String address) {
            this.address = address;
        }
    }

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        BluetoothManager manager = (BluetoothManager) getSystemService(Context.BLUETOOTH_SERVICE);
        adapter = manager == null ? null : manager.getAdapter();
        buildUi();
        render();
    }

    private void buildUi() {
        int pad = dp(16);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        root.setBackgroundColor(0xFFF4F4F4);

        TextView title = new TextView(this);
        title.setText("ODYSYX BLE Scanner");
        title.setTextSize(24);
        title.setTextColor(0xFF9B001B);
        title.setGravity(Gravity.CENTER_VERTICAL);
        root.addView(title, new LinearLayout.LayoutParams(-1, dp(48)));

        status = new TextView(this);
        status.setText("Scans nearby BLE advertisements only. It does not pair or connect.");
        status.setTextSize(14);
        root.addView(status, new LinearLayout.LayoutParams(-1, -2));

        duration = new Spinner(this);
        ArrayAdapter<String> durations = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"5 seconds", "10 seconds", "20 seconds"});
        durations.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        duration.setAdapter(durations);
        duration.setSelection(1);
        root.addView(duration, new LinearLayout.LayoutParams(-1, dp(48)));

        LinearLayout buttons = new LinearLayout(this);
        Button start = new Button(this);
        start.setText("Scan");
        start.setOnClickListener(v -> beginScan());
        Button stop = new Button(this);
        stop.setText("Stop");
        stop.setOnClickListener(v -> stopScan());
        buttons.addView(start, new LinearLayout.LayoutParams(0, dp(52), 1));
        buttons.addView(stop, new LinearLayout.LayoutParams(0, dp(52), 1));
        root.addView(buttons);

        filter = new EditText(this);
        filter.setSingleLine(true);
        filter.setHint("Filter by name or address");
        filter.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { render(); }
            @Override public void afterTextChanged(android.text.Editable s) { }
        });
        root.addView(filter, new LinearLayout.LayoutParams(-1, dp(52)));

        ScrollView scroll = new ScrollView(this);
        results = new TextView(this);
        results.setTextSize(14);
        results.setTextColor(0xFF161616);
        results.setPadding(dp(4), dp(10), dp(4), dp(20));
        results.setTypeface(android.graphics.Typeface.MONOSPACE);
        scroll.addView(results);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);
    }

    private void beginScan() {
        if (adapter == null) {
            showStatus("This device has no Bluetooth adapter.");
            return;
        }
        if (!hasScanPermissions()) {
            requestScanPermissions();
            return;
        }
        if (!adapter.isEnabled()) {
            try {
                startActivityForResult(new Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE), REQUEST_ENABLE_BT);
            } catch (SecurityException e) {
                showStatus("Allow Nearby devices permission, then enable Bluetooth in Android settings.");
            }
            return;
        }
        try {
            scanner = adapter.getBluetoothLeScanner();
            if (scanner == null) {
                showStatus("BLE scanner unavailable. Check Bluetooth and try again.");
                return;
            }
            devices.clear();
            render();
            scanner.startScan(scanCallback);
            scanning = true;
            int seconds = duration.getSelectedItemPosition() == 0 ? 5 : duration.getSelectedItemPosition() == 2 ? 20 : 10;
            showStatus("Scanning for " + seconds + " seconds…");
            handler.removeCallbacks(stopTask);
            handler.postDelayed(stopTask, seconds * 1000L);
        } catch (SecurityException e) {
            showStatus("Bluetooth permission denied. Allow Nearby devices and retry.");
        } catch (IllegalStateException e) {
            showStatus("Bluetooth scan could not start: " + e.getMessage());
        }
    }

    private final ScanCallback scanCallback = new ScanCallback() {
        @Override
        public void onScanResult(int callbackType, ScanResult result) {
            runOnUiThread(() -> addResult(result));
        }

        @Override
        public void onBatchScanResults(List<ScanResult> resultsBatch) {
            runOnUiThread(() -> {
                for (ScanResult result : resultsBatch) addResult(result);
            });
        }

        @Override
        public void onScanFailed(int errorCode) {
            runOnUiThread(() -> {
                scanning = false;
                showStatus("BLE scan failed (Android error " + errorCode + "). Check Bluetooth and permissions.");
            });
        }
    };

    private void addResult(ScanResult result) {
        try {
            String address = result.getDevice().getAddress();
            DeviceRow row = devices.computeIfAbsent(address, DeviceRow::new);
            String name = result.getScanRecord() == null ? null : result.getScanRecord().getDeviceName();
            if (name == null || name.trim().isEmpty()) name = result.getDevice().getName();
            row.name = name == null || name.trim().isEmpty() ? "Unknown" : name;
            row.rssi = result.getRssi();
            if (result.getScanRecord() != null) {
                List<android.os.ParcelUuid> services = result.getScanRecord().getServiceUuids();
                List<UUID> parsed = new ArrayList<>();
                if (services != null) for (android.os.ParcelUuid uuid : services) parsed.add(uuid.getUuid());
                row.uuids = parsed;
                row.manufacturer = manufacturerText(result.getScanRecord().getManufacturerSpecificData());
            }
            render();
        } catch (SecurityException e) {
            showStatus("Bluetooth permission denied while reading scan results.");
            stopScan();
        }
    }

    private String manufacturerText(SparseArray<byte[]> data) {
        if (data == null || data.size() == 0) return "-";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < data.size(); i++) {
            if (i > 0) out.append(", ");
            out.append(String.format(Locale.US, "0x%04X:", data.keyAt(i)));
            byte[] bytes = data.valueAt(i);
            for (byte value : bytes) out.append(String.format(Locale.US, "%02X", value & 0xFF));
        }
        return out.toString();
    }

    private void stopScan() {
        handler.removeCallbacks(stopTask);
        if (scanning && scanner != null) {
            try {
                scanner.stopScan(scanCallback);
            } catch (SecurityException e) {
                showStatus("Scan stopped; Android denied scanner cleanup permission.");
            }
        }
        boolean wasScanning = scanning;
        scanning = false;
        if (wasScanning) showStatus("Scan complete. Found " + devices.size() + " device(s).");
        render();
    }

    private boolean hasScanPermissions() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
                    && checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED;
        }
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.M
                || checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    private void requestScanPermissions() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            requestPermissions(new String[]{Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT}, REQUEST_PERMISSIONS);
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION}, REQUEST_PERMISSIONS);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQUEST_PERMISSIONS) {
            boolean granted = grantResults.length > 0;
            for (int result : grantResults) granted &= result == PackageManager.PERMISSION_GRANTED;
            if (granted) beginScan();
            else showStatus("Permission denied. Allow Nearby devices (Android 12+) or Location (Android 11 and older) to scan.");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_ENABLE_BT) {
            if (resultCode == RESULT_OK) beginScan();
            else showStatus("Bluetooth remains off. Enable it and press Scan.");
        }
    }

    private void render() {
        if (results == null) return;
        String query = filter == null || filter.getText() == null ? "" : filter.getText().toString().trim().toLowerCase(Locale.ROOT);
        List<DeviceRow> sorted = new ArrayList<>();
        for (DeviceRow row : devices.values()) {
            if (query.isEmpty() || row.name.toLowerCase(Locale.ROOT).contains(query) || row.address.toLowerCase(Locale.ROOT).contains(query)) sorted.add(row);
        }
        sorted.sort(Comparator.comparingInt((DeviceRow row) -> row.rssi).reversed());
        if (sorted.isEmpty()) {
            results.setText("No BLE advertisements yet.");
            return;
        }
        StringBuilder text = new StringBuilder();
        for (DeviceRow row : sorted) {
            text.append(row.name).append("\n").append(row.address).append("  RSSI ").append(row.rssi).append(" dBm\n");
            text.append("Type guess: ").append(guessType(row)).append("\n");
            text.append("Services: ");
            if (row.uuids.isEmpty()) text.append("-");
            else for (int i = 0; i < row.uuids.size(); i++) {
                if (i > 0) text.append(", ");
                text.append(row.uuids.get(i));
            }
            text.append("\nManufacturer: ").append(row.manufacturer).append("\n\n");
        }
        results.setText(text.toString());
    }

    private String guessType(DeviceRow row) {
        String text = row.name.toLowerCase(Locale.ROOT);
        for (UUID uuid : row.uuids) text += " " + uuid.toString().toLowerCase(Locale.ROOT);
        if (text.contains("180d") || text.contains("heart")) return "Heart rate device (guess)";
        if (text.contains("headset") || text.contains("earbud") || text.contains("speaker") || text.contains("audio") || text.contains("110b") || text.contains("1108")) return "Audio (guess)";
        if (text.contains("keyboard") || text.contains("1812")) return "Keyboard or HID (guess)";
        if (text.contains("mouse")) return "Mouse (guess)";
        if (text.contains("controller") || text.contains("gamepad")) return "Game controller (guess)";
        if (text.contains("watch") || text.contains("180a")) return "Watch or accessory (guess)";
        return "Unknown device type (guess)";
    }

    private void showStatus(String message) {
        if (status != null) status.setText(message);
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    @Override
    protected void onPause() {
        stopScan();
        super.onPause();
    }
}
