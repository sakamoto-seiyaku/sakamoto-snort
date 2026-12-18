package com.sakamoto.snort.androidruntime.debug.view;

import android.app.Activity;
import android.content.pm.LauncherActivityInfo;
import android.content.pm.LauncherApps;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.os.Handler;
import android.os.UserHandle;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.Spinner;

import com.sakamoto.snort.androidruntime.ApplicationCatalogEntry;
import com.sakamoto.snort.androidruntime.ApplicationSubjectId;
import com.sakamoto.snort.androidruntime.PackageManagerApplicationCatalogProvider;

import java.util.ArrayList;
import java.util.List;

public final class ApplicationSelector {
    private final Activity activity;
    private final Handler main;
    private final Spinner appSpinner;
    private final ImageView selectedAppIcon;
    private boolean suppressAppSelection;
    private ApplicationSubjectId selectedApplicationSubjectId;

    public ApplicationSelector(Activity activity, Handler main, LinearLayout appSelector, int iconSize) {
        this.activity = activity;
        this.main = main;
        appSelector.setOrientation(LinearLayout.HORIZONTAL);
        selectedAppIcon = new ImageView(activity);
        appSelector.addView(selectedAppIcon, new LinearLayout.LayoutParams(iconSize, iconSize));
        appSpinner = new Spinner(activity);
        appSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (suppressAppSelection) {
                    return;
                }
                ApplicationCatalogEntry row = selectedApplicationRow();
                selectedApplicationSubjectId = row == null ? null : row.subjectId;
                renderSelectedApplicationIcon(row);
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
                selectedApplicationSubjectId = null;
                renderSelectedApplicationIcon(null);
            }
        });
        appSelector.addView(appSpinner, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
    }

    public void refresh() {
        new Thread(() -> {
            List<ApplicationCatalogEntry> entries =
                    new PackageManagerApplicationCatalogProvider(activity).listApplications();
            ArrayList<ApplicationCatalogEntry> available = new ArrayList<>();
            for (ApplicationCatalogEntry entry : entries) {
                if (entry.available) available.add(entry);
            }
            main.post(() -> {
                if (!activity.isFinishing() && !activity.isDestroyed()) renderApplicationSelector(available);
            });
        }, "sakamoto-app-catalog").start();
    }

    private void renderApplicationSelector(List<ApplicationCatalogEntry> rows) {
        ArrayAdapter<ApplicationCatalogEntry> adapter =
                new ArrayAdapter<>(activity, android.R.layout.simple_spinner_item, rows);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);

        ApplicationSubjectId previousSubject = selectedApplicationSubjectId;
        int selectedPosition = -1;
        for (int i = 0; i < rows.size(); i++) {
            if (previousSubject != null && previousSubject.equals(rows.get(i).subjectId)) {
                selectedPosition = i;
                break;
            }
        }
        if (selectedPosition < 0 && !rows.isEmpty()) {
            selectedPosition = 0;
        }

        suppressAppSelection = true;
        appSpinner.setAdapter(adapter);
        if (selectedPosition >= 0) {
            appSpinner.setSelection(selectedPosition);
        }
        suppressAppSelection = false;

        ApplicationCatalogEntry row = selectedPosition < 0 ? null : rows.get(selectedPosition);
        selectedApplicationSubjectId = row == null ? null : row.subjectId;
        renderSelectedApplicationIcon(row);
    }

    public ApplicationCatalogEntry selectedApplicationRow() {
        if (appSpinner == null) {
            return null;
        }
        Object selected = appSpinner.getSelectedItem();
        if (selected instanceof ApplicationCatalogEntry) {
            return (ApplicationCatalogEntry) selected;
        }
        return null;
    }

    private void renderSelectedApplicationIcon(ApplicationCatalogEntry row) {
        if (selectedAppIcon == null) {
            return;
        }
        Drawable icon = row == null ? null : loadApplicationIcon(row);
        if (icon == null) {
            selectedAppIcon.setImageDrawable(null);
            selectedAppIcon.setContentDescription("No selected application icon");
        } else {
            selectedAppIcon.setImageDrawable(icon);
            selectedAppIcon.setContentDescription("Icon for " + row.label
                    + " subject " + row.subjectId.encode());
        }
    }

    private Drawable loadApplicationIcon(ApplicationCatalogEntry row) {
        LauncherApps launcherApps = activity.getSystemService(LauncherApps.class);
        UserHandle user = UserHandle.getUserHandleForUid(row.subjectId.uid);
        if (launcherApps != null && user != null) {
            try {
                List<LauncherActivityInfo> activities =
                        launcherApps.getActivityList(row.packageName, user);
                if (activities != null && !activities.isEmpty()) {
                    Drawable icon = activities.get(0).getBadgedIcon(0);
                    if (icon != null) {
                        return icon;
                    }
                    return activities.get(0).getIcon(0);
                }
            } catch (RuntimeException ignored) {
                // Fall through to the current-user PackageManager fallback below.
            }
        }
        try {
            return activity.getPackageManager().getApplicationIcon(row.packageName);
        } catch (PackageManager.NameNotFoundException | RuntimeException ignored) {
            return null;
        }
    }

}
