import sqlite3
import os
from datetime import datetime

class DatabaseManager:
    """
    Manages SQLite database connections and operations to satisfy the
    coursework requirement for a 'persistence storage mechanism'.
    Logs operations (encoding/decoding) performed by the user.
    """
    def __init__(self, db_path="data/history.db"):
        self.db_path = db_path
        # Ensure directory exists
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._init_db()

    def _init_db(self):
        """Initializes the database schema if it doesn't exist."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS operations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            action_type TEXT NOT NULL,
            image_path TEXT NOT NULL,
            status TEXT NOT NULL
        )
        ''')
        
        conn.commit()
        conn.close()

    def log_operation(self, action_type: str, image_path: str, status: str = "Success"):
        """
        Logs a specific steganography operation to the database.
        
        :param action_type: Either 'Encode' or 'Decode'
        :param image_path: Path of the image processed
        :param status: Outline if it was a 'Success' or 'Failed'
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        cursor.execute('''
        INSERT INTO operations (timestamp, action_type, image_path, status)
        VALUES (?, ?, ?, ?)
        ''', (timestamp, action_type, image_path, status))
        
        conn.commit()
        conn.close()

    def get_history(self) -> list:
        """
        Retrieves all past operations ordered by most recent first.
        Returns a list of tuples: (id, timestamp, action_type, image_path, status).
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM operations ORDER BY timestamp DESC')
        rows = cursor.fetchall()
        
        conn.close()
        return rows
