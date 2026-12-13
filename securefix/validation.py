SCENARIOS = {
    "Successful remediation": ("Pass","Pass","Pass"),
    "Build failure": ("Fail","Skipped","Skipped"),
    "Test failure": ("Pass","Fail","Skipped"),
    "Finding remains": ("Pass","Pass","Fail"),
}


def counts(db):
    return db.execute("""SELECT count(*) FILTER (WHERE status NOT IN ('Validated','Risk Accepted')),
        count(*) FILTER (WHERE status NOT IN ('Validated','Risk Accepted')
            AND json_extract(payload,'$.severity')='Critical'),
        count(*) FILTER (WHERE status='Validated') FROM findings""").fetchone()


def record(db, stamp, fid, scenario, before):
    after = counts(db)
    pairs = [v for pair in zip(before, after) for v in pair]
    db.execute("INSERT INTO validations VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,?)",
               (stamp, fid, scenario, *SCENARIOS[scenario], *pairs))
