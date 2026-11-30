"""Tkinter login, dashboards, and shared camera preview."""
import json
import math
import sys
import time
import tkinter as tk
from concurrent.futures import Future
from threading import Thread
from tkinter import messagebox, simpledialog, ttk

import cv2
from PIL import Image, ImageTk

from monitor_launcher import ensure_monitor, monitor_running, stop_monitor
from auth_backend import AuthBackend, SAMPLE_COUNT, evaluate_samples
from security_monitor import STATISTICS_FILE, counts_with_rates, is_authentication, new_counts, read_events

COUNTDOWN_SECONDS = 3
FACE_WARNING = "Multiple faces detected. Please ensure only one person is visible."
RETRY_MESSAGE = "Face ID authentication failed. Please try again."
LOCKED_MESSAGE = "Face ID unavailable after 3 failed attempts. Please sign in using your password."
ACCOUNT_LOCKED_MESSAGE = "Account locked: {reason}. Contact an administrator."


def display_score(score):
    return f"{score:.3f}" if isinstance(score, (int, float)) else "-"


def read_dashboard(username, admin):
    rows = []
    for event in read_events():
        account = event.get("requested_user")
        if not is_authentication(event) or (not admin and account != username):
            continue
        timestamp = event.get("timestamp")
        if isinstance(timestamp, str):
            timestamp = timestamp[:19].replace("T", " ")
        values = (timestamp or "-", "Success" if event.get("result") == "recognized" else "Failed",
                  display_score(event.get("similarity")), str(event.get("liveness") or "-").title())
        rows.append((account or "-", *values) if admin else values)
    counts = None
    if admin:
        try:
            with STATISTICS_FILE.open(encoding="utf-8") as source:
                counts = json.load(source)["overall"]
        except FileNotFoundError:
            counts = counts_with_rates(new_counts())
    return rows[::-1], counts


class FaceGUI:
    def __init__(self, root):
        self.root = root
        self.auth = AuthBackend()
        self.screen = None
        self.cap = None
        self.camera_job = None
        self.current_user = None
        self.selected_user = None
        root.title("Facial Authentication")
        root.geometry("850x700")
        root.minsize(730, 590)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.show_accounts()

    def page(self, title):
        self.stop_camera()
        if self.screen is not None:
            self.screen.destroy()
        self.screen = ttk.Frame(self.root, padding=20)
        self.screen.pack(fill="both", expand=True)
        ttk.Label(self.screen, text=title, font=("Segoe UI", 18, "bold")).pack(pady=(0, 12))

    @staticmethod
    def button(parent, text, command, **options):
        button = ttk.Button(parent, text=text, command=command)
        button.pack(**options)
        return button

    def show_accounts(self):
        self.current_user = self.selected_user = None
        self.page("Facial Authentication")
        ttk.Label(self.screen, text="Select Account").pack(pady=(0, 12))
        names = sorted(self.auth.accounts, key=lambda name: (not self.auth.is_admin(name), name.casefold()))
        picker = ttk.Frame(self.screen)
        picker.pack()
        if len(names) > 8:
            canvas = tk.Canvas(picker, highlightthickness=0, borderwidth=0)
            scrollbar = ttk.Scrollbar(picker, orient="vertical", command=canvas.yview)
            canvas.configure(yscrollcommand=scrollbar.set)
            canvas.pack(side="left")
            scrollbar.pack(side="right", fill="y")
            users = ttk.Frame(canvas)
            canvas.create_window(0, 0, window=users, anchor="nw")

            def size_picker(_event):
                canvas.configure(width=users.winfo_reqwidth(), scrollregion=canvas.bbox("all"))

            users.bind("<Configure>", size_picker)
        else:
            users = picker

        for name in names:
            label = "Admin" if name == "root" and self.auth.is_admin(name) else name
            if self.auth.accounts[name].get("locked"):
                label += " (locked)"
            button = self.button(users, label, lambda username=name: self.select_account(username),
                                 fill="x", ipadx=16, ipady=6, pady=3)
            button.configure(width=32)
            if len(names) > 8:
                button.bind("<FocusIn>", lambda event: canvas.yview_moveto(
                    max(0, event.widget.winfo_y() - 6) / users.winfo_height()))

        self.button(self.screen, "+ Add User", self.add_user, pady=(14, 0))

    def select_account(self, username):
        self.selected_user = username
        if self.auth.is_locked(username):
            self.show_methods()
        elif self.auth.is_admin(username):
            self.show_password()
        else:
            self.show_methods()

    def show_methods(self):
        self.page(self.selected_user)
        account_locked = self.auth.is_locked(self.selected_user)
        ttk.Label(self.screen, text="Choose Login Method").pack(pady=10)
        face = self.button(self.screen, "Face ID", self.face_login, pady=4, ipadx=25)
        if account_locked:
            face.state(["disabled"])
            self.locked_label = ttk.Label(
                self.screen, wraplength=500,
                text=ACCOUNT_LOCKED_MESSAGE.format(reason=self.auth.lock_reason(self.selected_user)))
            self.locked_label.pack(pady=6)
        elif self.auth.face_id_locked(self.selected_user):
            face.state(["disabled"])
            ttk.Label(self.screen, text=LOCKED_MESSAGE, wraplength=500).pack(pady=6)
        password = self.button(self.screen, "Password", self.show_password, pady=4, ipadx=25)
        if account_locked:
            password.state(["disabled"])
        self.button(self.screen, "Back", self.show_accounts, pady=4)

    def ask_secret(self, title, prompt):
        return simpledialog.askstring(title, prompt, show="*", parent=self.root)

    def show_password(self):
        username = self.selected_user
        admin = self.auth.is_admin(username)
        self.page("Administrator Login" if admin else f"Password Login — {username}")
        ttk.Label(self.screen, text="Password").pack()
        entry = ttk.Entry(self.screen, show="*", width=32)
        entry.pack(pady=8)
        entry.focus_set()
        status = ttk.Label(self.screen)
        status.pack(pady=4)

        def submit(_event=None):
            password = entry.get()
            entry.delete(0, "end")
            if self.auth.is_locked(username):
                self.show_methods()
                return
            if not self.auth.check_password(username, password):
                status.configure(text="Incorrect password.")
                return
            if self.auth.accounts[username].get("change_required"):
                if not self.change_temporary_password(username, password):
                    status.configure(text="Set a new password to continue.")
                    return
            try:
                self.auth.clear_face_failures(username)
            except OSError:
                messagebox.showwarning("Face ID", "Could not save the Face ID reset.", parent=self.root)
            self.current_user = username
            self.dashboard()

        entry.bind("<Return>", submit)
        self.button(self.screen, "Sign In", submit, pady=4)
        self.button(self.screen, "Back", self.show_accounts if admin else self.show_methods, pady=4)

    def new_password(self, title):
        password = self.ask_secret(title, "Password (at least 8 characters)")
        if password is None:
            return None
        confirmation = self.ask_secret(title, "Confirm password")
        if confirmation is None:
            return None
        return password, confirmation

    def change_temporary_password(self, username, old_password):
        credentials = self.new_password("Replace Temporary Password")
        if credentials is None:
            return False
        try:
            self.auth.replace_temporary_password(username, old_password, *credentials)
        except (ValueError, OSError) as exc:
            messagebox.showerror("Password", str(exc), parent=self.root)
            return False
        return True

    def logout(self):
        self.auth.send_security_event("logout", username=self.current_user)
        self.show_accounts()

    def dashboard(self):
        if self.current_user is None:
            return
        username = self.current_user
        admin = self.auth.is_admin(username)
        self.page("Administrator Dashboard" if admin else f"Welcome, {username}")
        screen = self.screen
        controls = ttk.Frame(screen)
        controls.pack(fill="x", pady=(0, 8))
        self.button(controls, "Logout", self.logout, side="right")
        if admin:
            self.button(controls, "Add User", self.add_user, side="left", padx=(0, 6))
            self.button(controls, "Delete User", self.delete_user, side="left", padx=(0, 6))
            self.button(controls, "Unlock Account", self.unlock_user, side="left", padx=(0, 6))
            self.button(controls, "Face Recognition Test", self.diagnostics, side="left", padx=(0, 6))
        statistics = ttk.Label(screen)
        if admin:
            statistics.pack(anchor="w", pady=6)
        ttk.Label(screen, text="Facial Authentication History").pack(anchor="w", pady=(8, 4))
        panel = ttk.Frame(screen)
        panel.pack(fill="both", expand=True)
        columns = ("Timestamp", "Result", "Similarity", "Liveness")
        if admin:
            columns = ("Account", *columns)
        table = ttk.Treeview(panel, columns=columns, show="headings")
        scrollbar = ttk.Scrollbar(panel, orient="vertical", command=table.yview)
        table.configure(yscrollcommand=scrollbar.set)
        table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        for column in columns:
            table.heading(column, text=column)
            table.column(column, width=170 if column == "Timestamp" else 108, anchor="w")

        status = ttk.Label(screen)
        status.pack(anchor="w", pady=4)

        def refresh():
            refresh_button.state(["disabled"])
            status.configure(text="Loading history…")
            future = Future()

            def load():
                try:
                    future.set_result(read_dashboard(username, admin))
                except (OSError, ValueError, TypeError, KeyError) as exc:
                    future.set_exception(exc)

            def show():
                if self.screen is not screen:
                    return
                if not future.done():
                    screen.after(50, show)
                    return
                refresh_button.state(["!disabled"])
                try:
                    rows, counts = future.result()
                except (OSError, ValueError, TypeError, KeyError) as exc:
                    status.configure(text=f"Could not load history: {exc}")
                    return
                table.delete(*table.get_children())
                for row in rows:
                    table.insert("", "end", values=row)
                status.configure(text="" if rows else "No Face ID attempts recorded.")
                if counts is not None:
                    statistics.configure(text=(
                        f"Total attempts {counts['total_attempts']}    "
                        f"Successful {counts['successful_attempts']}    "
                        f"Failed {counts['failed_attempts']}    "
                        f"Success rate {counts['success_rate']:.1%}"
                    ))

            Thread(target=load, daemon=True).start()
            screen.after(50, show)

        refresh_button = self.button(screen, "Refresh", refresh, anchor="w")
        refresh_button.state(["disabled"])
        # Allow the monitor to append the most recent UDP event before reading.
        screen.after(250, refresh)

    def add_user(self):
        back = self.dashboard if self.auth.is_admin(self.current_user) else self.show_accounts
        admin_password = self.ask_secret("Add User", "Administrator password")
        if admin_password is None:
            return
        actor = self.auth.authorize_admin(admin_password)
        if actor is None:
            messagebox.showerror("Access denied", "Administrator authorization is required.",
                                 parent=self.root)
            return
        username = simpledialog.askstring("Add User", "New username", parent=self.root)
        if username is None:
            return
        username = username.strip()
        try:
            self.auth.validate_username(username)
            credentials = self.new_password("Add User")
            if credentials is None:
                return
            self.auth.validate_password(*credentials)
        except ValueError as exc:
            messagebox.showerror("Add User", str(exc), parent=self.root)
            return

        def save():
            try:
                self.auth.create_account(actor, username, *credentials, self.frame, self.faces)
            except (ValueError, OSError, cv2.error) as exc:
                messagebox.showerror("Enrollment", str(exc), parent=self.root)
                return
            if self.current_user:
                self.logout()
            else:
                self.show_accounts()

        self.open_camera(f"Enroll Face ID — {username}", "enroll", back, "Cancel",
                         "Save Face", save)

    def delete_user(self):
        actor = self.current_user
        if not self.auth.is_admin(actor):
            return
        users = sorted(name for name in self.auth.accounts if not self.auth.is_admin(name))
        if not users:
            messagebox.showinfo("Delete User", "No regular accounts to delete.", parent=self.root)
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Delete User")
        dialog.transient(self.root)
        dialog.grab_set()
        ttk.Label(dialog, text="Select an account to delete").pack(padx=20, pady=8)
        selected = ttk.Combobox(dialog, values=users, state="readonly")
        selected.current(0)
        selected.pack(padx=20, pady=8)

        def confirm():
            user = selected.get()
            if not messagebox.askyesno("Delete User", f"Delete {user} and their face enrollment?",
                                       parent=dialog):
                return
            try:
                self.auth.delete_account(actor, user)
            except OSError as exc:
                messagebox.showerror("Delete User", str(exc), parent=dialog)
                return
            dialog.destroy()
            self.dashboard()

        self.button(dialog, "Delete User", confirm, pady=8)
        self.button(dialog, "Cancel", dialog.destroy, pady=(0, 8))

    def unlock_user(self):
        actor = self.current_user
        if not self.auth.is_admin(actor):
            return
        self.auth.refresh_accounts()
        users = sorted(name for name, record in self.auth.accounts.items() if record.get("locked"))
        if not users:
            messagebox.showinfo("Unlock Account", "No locked accounts.", parent=self.root)
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Unlock Account")
        dialog.transient(self.root)
        dialog.grab_set()
        ttk.Label(dialog, text="Select an account to unlock").pack(padx=20, pady=8)
        selected = ttk.Combobox(dialog, values=users, state="readonly")
        selected.current(0)
        selected.pack(padx=20, pady=8)

        def confirm():
            user = selected.get()
            if not messagebox.askyesno("Unlock Account", f"Unlock {user}?", parent=dialog):
                return
            try:
                self.auth.unlock_account(actor, user)
            except (PermissionError, OSError) as exc:
                messagebox.showerror("Unlock Account", str(exc), parent=dialog)
                return
            dialog.destroy()
            self.dashboard()

        self.button(dialog, "Unlock Account", confirm, pady=8)
        self.button(dialog, "Cancel", dialog.destroy, pady=(0, 8))

    def face_login(self):
        if (self.auth.is_admin(self.selected_user) or self.auth.is_locked(self.selected_user)
                or self.auth.face_id_locked(self.selected_user)):
            return
        self.deadline = None
        self.samples = []
        self.retry_until = 0
        self.open_camera(f"Face ID Authentication — {self.selected_user}", "authentication",
                         self.show_methods, "Cancel")

    def diagnostics(self):
        if self.auth.is_admin(self.current_user):
            self.open_camera("Face Recognition Test", "diagnostic", self.dashboard, "Back",
                             "Log Attempt", self.log_diagnostic)

    def log_diagnostic(self):
        sent = self.auth.log_attempt(self.results, mode="diagnostic", actor=self.current_user)
        self.camera_status.configure(text="Logged diagnostic attempt." if sent else "Could not send event.")

    def open_camera(self, title, mode, back, back_label, action_label=None, action=None):
        self.page(title)
        self.mode = mode
        controls = ttk.Frame(self.screen)
        controls.pack(side="bottom", pady=8)
        self.camera_action = None
        if action is not None:
            self.camera_action = self.button(controls, action_label, action, side="left", padx=5)
            self.camera_action.state(["disabled"])
        self.button(controls, back_label, back, side="left", padx=5)
        self.camera_status = ttk.Label(self.screen, anchor="center")
        self.camera_status.pack(side="bottom", fill="x", pady=4)
        self.video = ttk.Label(self.screen, text="Opening camera…", anchor="center")
        self.video.pack(fill="both", expand=True)
        self.cap = cv2.VideoCapture(0, cv2.CAP_DSHOW if sys.platform == "win32" else cv2.CAP_ANY)
        if not self.cap.isOpened():
            self.cap.release()
            self.cap = cv2.VideoCapture(0)
        if not self.cap.isOpened():
            self.stop_camera()
            self.video.configure(text="Camera unavailable")
            self.camera_status.configure(text="Could not open the webcam.")
            return
        self.cap.set(cv2.CAP_PROP_FRAME_WIDTH, 1280)
        self.cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 720)
        self.camera_job = self.root.after(30, self.tick)

    def stop_camera(self):
        if self.camera_job is not None:
            self.root.after_cancel(self.camera_job)
            self.camera_job = None
        if self.cap is not None:
            self.cap.release()
            self.cap = None
        self.frame, self.faces, self.results = None, (), []

    def process_login_frame(self, now):
        count = len(self.faces)
        if count != 1:
            self.deadline = None
            self.samples.clear()
        if count > 1:
            return FACE_WARNING
        if now < self.retry_until:
            return RETRY_MESSAGE
        if count == 0:
            return "Look at the camera."
        if self.deadline is None:
            self.deadline = now + COUNTDOWN_SECONDS
        remaining = self.deadline - now
        if remaining > 0:
            return f"Look at the camera    {math.ceil(remaining)}"
        sample = self.auth.analyze_face(self.frame, self.faces[0], self.selected_user)
        if sample["liveness"] == "undecided":
            # Face too close to the frame edge: not a spoof verdict, skip this frame.
            return "Move your face into the centre of the frame."
        self.samples.append(sample)
        if len(self.samples) < SAMPLE_COUNT:
            return "Verifying…"

        result = evaluate_samples(self.samples)
        if self.auth.is_locked(self.selected_user):
            # Locked (e.g. by the incident responder) while this attempt was running.
            self.auth.log_attempt([result], mode="authentication", requested_user=self.selected_user)
            self.show_methods()
            return ""
        if result["result"] == "recognized":
            try:
                self.auth.clear_face_failures(self.selected_user)
            except OSError:
                print("Could not save the Face ID reset.", flush=True)
            self.auth.log_attempt([result], mode="authentication", requested_user=self.selected_user)
            self.current_user = self.selected_user
            self.dashboard()
            return ""
        try:
            self.auth.record_face_failure(self.selected_user)
        except OSError:
            print("Could not save the Face ID failure count.", flush=True)
        self.auth.log_attempt([result], mode="authentication", requested_user=self.selected_user)
        if self.auth.face_id_locked(self.selected_user):
            self.show_methods()
            return ""
        self.deadline = None
        self.samples.clear()
        self.retry_until = time.monotonic() + 1.2
        return RETRY_MESSAGE

    def tick(self):
        self.camera_job = None
        self.frame, self.faces, self.results = None, (), []
        if self.camera_action is not None:
            self.camera_action.state(["disabled"])
        try:
            ok, frame = self.cap.read()
            if not ok:
                self.video.configure(image="", text="Camera frame unavailable")
                if self.mode == "authentication":
                    self.process_login_frame(time.monotonic())
                self.camera_status.configure(text="Could not read webcam frame.")
                return
            self.frame = frame
            self.faces = self.auth.detect(frame)
            if self.mode == "authentication":
                status = self.process_login_frame(time.monotonic())
                if self.cap is None:
                    return
                self.camera_status.configure(text=status)
                preview = frame
            else:
                preview = self.annotate(frame)
            img = Image.fromarray(cv2.cvtColor(preview, cv2.COLOR_BGR2RGB))
            img.thumbnail((max(320, self.video.winfo_width()), max(240, self.video.winfo_height())))
            self.video.image = ImageTk.PhotoImage(img)
            self.video.configure(image=self.video.image, text="")
        except (cv2.error, ValueError) as exc:
            if self.mode == "authentication":
                self.deadline = None
                self.samples.clear()
            self.camera_status.configure(text="Camera processing failed.")
            print(f"Camera processing failed: {exc}", flush=True)
        finally:
            if self.cap is not None:
                self.camera_job = self.root.after(30, self.tick)

    def annotate(self, frame):
        preview = frame.copy()
        diagnostic = self.mode == "diagnostic"
        if diagnostic:
            self.results = [self.auth.analyze_face(frame, face) for face in self.faces]
            if self.results:
                self.camera_action.state(["!disabled"])
        else:
            count = len(self.faces)
            self.camera_status.configure(text=FACE_WARNING if count > 1 else "Show exactly one face.")
            if count == 1:
                self.camera_action.state(["!disabled"])
        for index, face in enumerate(self.faces):
            x, y, w, h = map(int, face[:4])
            color = (0, 255, 0)
            cv2.rectangle(preview, (x, y), (x + w, y + h), color, 2)
            if diagnostic:
                result = self.results[index]
                lines = (f"{result['identity'] or 'Unknown'} | Similarity: {display_score(result['similarity'])}",
                         "Move into the frame to check liveness" if result["liveness"] == "undecided" else
                         f"Liveness: {result['liveness'].upper()} | Score: {display_score(result['liveness_score'])}")
                for row, line in enumerate(lines):
                    cv2.putText(preview, line, (max(0, x), max(22, y - 30) + 22 * row),
                                cv2.FONT_HERSHEY_SIMPLEX, 0.6, color, 2)
        return preview

    def close(self):
        self.stop_camera()
        self.auth.sender.close()
        self.root.destroy()


def main():
    monitor = ensure_monitor()
    try:
        return run_gui(monitor_missing=monitor is None and not monitor_running())
    finally:
        stop_monitor(monitor)


def run_gui(monitor_missing=False):
    root = tk.Tk()
    if monitor_missing:
        root.after(200, lambda: messagebox.showwarning(
            "Security monitor",
            "The security monitor could not be started. Face ID attempts will not be recorded.",
            parent=root))
    try:
        gui = FaceGUI(root)
    except (OSError, ValueError) as exc:
        messagebox.showerror("Startup error", str(exc), parent=root)
        root.destroy()
        return 1
    try:
        root.mainloop()
    except KeyboardInterrupt:
        if root.winfo_exists():
            gui.close()
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
