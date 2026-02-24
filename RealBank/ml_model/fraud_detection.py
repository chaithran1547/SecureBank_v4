from datetime import datetime, timedelta

class FraudDetector:
    HIGH_VALUE    = 40000
    DAILY_LIMIT   = 50000
    VELOCITY_MAX  = 5
    VELOCITY_SECS = 60

    def analyze(self, conn, account_number, amount, txn_type, ip=""):
        reasons, score = [], 0
        if amount > self.HIGH_VALUE:
            reasons.append(f"High-value: Rs.{amount:,.0f}"); score += 40
        cutoff = (datetime.now()-timedelta(seconds=self.VELOCITY_SECS)).strftime('%Y-%m-%d %H:%M:%S')
        cnt = conn.execute(
            "SELECT COUNT(*) FROM transactions WHERE (from_account=? OR to_account=?) AND created_at>?",
            (account_number,account_number,cutoff)).fetchone()[0]
        if cnt >= self.VELOCITY_MAX:
            reasons.append(f"Velocity: {cnt} txns/{self.VELOCITY_SECS}s"); score += 50
        h = datetime.now().hour
        if 1 <= h <= 5:
            reasons.append(f"Off-hours ({h:02d}:xx)"); score += 20
        if ip:
            last = conn.execute(
                "SELECT ip_address FROM transactions WHERE from_account=? AND ip_address IS NOT NULL ORDER BY created_at DESC LIMIT 1",
                (account_number,)).fetchone()
            if last and last['ip_address'] and last['ip_address'] != ip:
                reasons.append("IP changed"); score += 25
        today = datetime.now().strftime('%Y-%m-%d')
        daily = conn.execute(
            "SELECT COALESCE(SUM(amount),0) FROM transactions WHERE from_account=? AND date(created_at)=? AND status='Success'",
            (account_number,today)).fetchone()[0]
        daily_exc = (daily+amount) > self.DAILY_LIMIT
        if daily_exc: reasons.append(f"Daily limit breach"); score += 30
        if   score>=80: sev="Critical"
        elif score>=50: sev="High"
        elif score>=30: sev="Medium"
        else:           sev="Low"
        return {"is_fraud":score>=30,"reasons":reasons,"severity":sev,
                "score":score,"daily_exceeded":daily_exc,"daily_used":daily}

fraud_detector = FraudDetector()
