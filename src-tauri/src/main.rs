#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Deserialize;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::sync::Mutex;
use tauri::Manager;
use tauri_plugin_dialog::DialogExt;

#[derive(Debug, Deserialize)]
pub struct FileFilter {
    pub name: String,
    pub extensions: Vec<String>,
}

#[derive(Default)]
pub struct AllowedPaths(pub Mutex<HashSet<String>>);

#[tauri::command]
async fn open_files(
    app: tauri::AppHandle,
    state: tauri::State<'_, AllowedPaths>,
    filters: Vec<FileFilter>,
) -> Result<Vec<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut builder = app.dialog().file();

    for filter in filters {
        let exts: Vec<&str> = filter.extensions.iter().map(|s| s.as_str()).collect();
        builder = builder.add_filter(filter.name, &exts);
    }

    builder.pick_files(move |paths| {
        let _ = tx.send(paths);
    });

    match rx.recv().map_err(|e| e.to_string())? {
        Some(paths) => {
            let mut result = Vec::new();
            let mut allowed = state.0.lock().map_err(|e| e.to_string())?;
            for path in paths {
                let resolved_path = path.into_path().map_err(|e| e.to_string())?;
                let path_str = resolved_path.display().to_string();
                allowed.insert(path_str.clone());
                result.push(path_str);
            }
            Ok(result)
        }
        None => Ok(vec![]),
    }
}

#[tauri::command]
async fn save_file(
    app: tauri::AppHandle,
    state: tauri::State<'_, AllowedPaths>,
    suggested_name: String,
    filters: Vec<FileFilter>,
) -> Result<String, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut builder = app.dialog().file().set_file_name(suggested_name);

    for filter in filters {
        let exts: Vec<&str> = filter.extensions.iter().map(|s| s.as_str()).collect();
        builder = builder.add_filter(filter.name, &exts);
    }

    builder.save_file(move |path| {
        let _ = tx.send(path);
    });

    match rx.recv().map_err(|e| e.to_string())? {
        Some(path) => {
            let resolved_path = path.into_path().map_err(|e| e.to_string())?;
            let path_str = resolved_path.display().to_string();
            state.0.lock().map_err(|e| e.to_string())?.insert(path_str.clone());
            Ok(path_str)
        }
        None => Err("No file selected".to_string()),
    }
}

#[tauri::command]
fn read_file(state: tauri::State<'_, AllowedPaths>, path: String) -> Result<Vec<u8>, String> {
    let allowed = state.0.lock().map_err(|e| e.to_string())?;
    if !allowed.contains(&path) {
        return Err("Permission denied: Path has not been authorized.".to_string());
    }
    fs::read(&path).map_err(|e| e.to_string())
}

#[tauri::command]
fn write_file(state: tauri::State<'_, AllowedPaths>, path: String, data: Vec<u8>) -> Result<(), String> {
    let allowed = state.0.lock().map_err(|e| e.to_string())?;
    if !allowed.contains(&path) {
        return Err("Permission denied: Path has not been authorized.".to_string());
    }
    fs::write(&path, data).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_temp_dir() -> String {
    env::temp_dir().display().to_string()
}

fn main() {
    tauri::Builder::default()
        .manage(AllowedPaths::default())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .invoke_handler(tauri::generate_handler![
            open_files,
            save_file,
            read_file,
            write_file,
            get_temp_dir
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

