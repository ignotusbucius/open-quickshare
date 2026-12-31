use crate::AppState;

#[tauri::command]
pub fn change_receive_subfolders(enabled: bool, state: tauri::State<'_, AppState>) {
    info!("change_receive_subfolders: {enabled:?}");

    state.rqs.lock().unwrap().set_session_subfolders(enabled);
}
