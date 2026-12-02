/** Load the console again from the server. Its own module so a test can replace it. */
export function reloadConsole(): void {
  window.location.reload();
}
