import hashlib
import os

import psutil

from monitor import Monitor

class ProcessMonitor(Monitor):
    """Monitor running processes and check their hashes against OSINT services.

    This monitor computes SHA256 hashes of process binaries and sends
    unknown hashes to the OSINT queue for threat intelligence analysis.
    """

    def __init__(self, print_lock, osint_queue, db_lock, db_path, expiration):
        """Initialize the Process Monitor.

        Args:
            print_lock: Threading lock for synchronized printing
            osint_queue: Queue for sending process hashes to OSINT handler
            db_lock: Threading lock for database operations
            db_path: Path to the SQLite database file
            expiration: Number of days before rechecking process reputation
        """
        super().__init__(print_lock, osint_queue, db_lock, db_path, expiration)
        self.create_process_table()

    def create_process_table(self):
        """Create the known_processes table in the database if it doesn't exist."""
        create_sql = '''
            CREATE TABLE IF NOT EXISTS known_processes (
                sha256_hash TEXT PRIMARY KEY,
                process_name TEXT,
                last_check TIMESTAMP,
                positives INTEGER DEFAULT 0,
                tags TEXT
            )
        '''
        self.create_table(create_sql)

    def is_process_known(self, sha256_hash):
        """Check if a process hash is already known in the database and not expired.

        Args:
            sha256_hash: The SHA256 hash of the process binary to check

        Returns:
            bool: True if hash is known and not expired, False otherwise
        """
        query_sql = '''
            SELECT 1 FROM known_processes
            WHERE sha256_hash = ? AND last_check > ?
        '''
        return self.is_known(query_sql, sha256_hash)

    def run(self):
        """Monitor running processes and analyze them using OSINT."""
        while not self.stop_event.is_set():
            for proc in psutil.process_iter(['pid', 'name', 'exe']):
                try:
                    exe_path = proc.info['exe']
                    process_name = proc.info['name']

                    if exe_path and os.path.isfile(exe_path):
                        with open(exe_path, 'rb') as f:
                            process_binary = f.read()
                            sha256_hash = hashlib.sha256(process_binary).hexdigest()

                        if sha256_hash not in self.local_cache and not self.is_process_known(sha256_hash):
                            with self.print_lock:
                                print(f"Checking process: {process_name} (SHA256: {sha256_hash[:16]}...)")
                            self.local_cache.add(sha256_hash)
                            # Send the SHA256 hash and process name to the OSINT queue
                            self.osint_queue.put((sha256_hash, process_name))

                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, FileNotFoundError):
                    pass

            self.stop_event.wait(1)
        self.cleanup()

    def stop_monitoring(self):
        """Request the monitoring thread to stop."""
        super().stop_monitoring()

    def cleanup(self):
        """Clean up resources and close connections."""
        super().cleanup()
        with self.print_lock:
            print("[*] Stopping process monitoring.")