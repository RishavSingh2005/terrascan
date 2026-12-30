import argparse
from .db import Base, engine, SessionLocal
from .ingestion.feeds import sync_vulnerability_intelligence

def main():
    parser = argparse.ArgumentParser(description="TERRASCAN command line")
    parser.add_argument("command", choices=["init-db", "sync"])
    args = parser.parse_args()
    Base.metadata.create_all(bind=engine)
    if args.command == "init-db":
        print("Database initialised.")
    elif args.command == "sync":
        with SessionLocal() as db:
            print(sync_vulnerability_intelligence(db))

if __name__ == "__main__":
    main()
