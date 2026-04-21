#!/usr/bin/env python3
"""
Utility: Tag IAM users with their email addresses.

Since IAM users don't have emails natively, this script adds an 'Email'
tag to each user so the compliance automation can send individual notifications.

Usage:
    # Interactive - prompts for each untagged user
    python tag_users.py --config config.yaml

    # Bulk from CSV (format per line: username,email)
    python tag_users.py --config config.yaml --csv users.csv

    # Show current tags (read-only)
    python tag_users.py --config config.yaml --list
"""

import argparse
import csv
import sys

import boto3
import yaml


def load_config(path):
    with open(path) as f:
        return yaml.safe_load(f)


def tag_user(iam_client, username, email, tag_key):
    try:
        iam_client.tag_user(
            UserName=username,
            Tags=[{"Key": tag_key, "Value": email}],
        )
        print(f"  + Tagged {username} -> {email}")
    except Exception as e:
        print(f"  ! Failed to tag {username}: {e}")


def list_mode(iam_client, tag_key, excluded):
    paginator = iam_client.get_paginator("list_users")
    print(f"{'Username':<30} {'Email Tag':<40}")
    print("-" * 70)
    for page in paginator.paginate():
        for user in page["Users"]:
            username = user["UserName"]
            if username in excluded:
                continue
            tags = iam_client.list_user_tags(UserName=username)
            tag_map = {t["Key"]: t["Value"] for t in tags["Tags"]}
            email = tag_map.get(tag_key, "(not set)")
            print(f"  {username:<28} {email:<40}")


def interactive_mode(iam_client, tag_key, excluded):
    paginator = iam_client.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page["Users"]:
            username = user["UserName"]
            if username in excluded:
                continue
            tags = iam_client.list_user_tags(UserName=username)
            existing = {t["Key"]: t["Value"] for t in tags["Tags"]}
            if tag_key in existing:
                print(f"  - {username} already tagged: {existing[tag_key]}")
                continue
            email = input(f"  Email for '{username}' (Enter to skip): ").strip()
            if email:
                tag_user(iam_client, username, email, tag_key)


def csv_mode(iam_client, csv_path, tag_key):
    with open(csv_path) as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 2:
                continue
            username, email = row[0].strip(), row[1].strip()
            if username and email:
                tag_user(iam_client, username, email, tag_key)


def main():
    parser = argparse.ArgumentParser(description="Tag IAM users with email addresses")
    parser.add_argument("--config", required=True, help="Path to config.yaml")
    parser.add_argument("--csv", help="CSV file with username,email rows")
    parser.add_argument("--list", action="store_true", help="List current email tags (read-only)")
    args = parser.parse_args()

    config = load_config(args.config)
    region = config["aws"]["region"]
    tag_key = config["tags"]["email_tag_key"]
    excluded = set(config.get("excluded_users") or [])

    iam = boto3.client("iam", region_name=region)

    print(f"IAM User Email Tagger")
    print(f"  Region:  {region}")
    print(f"  Tag key: {tag_key}")
    print()

    if args.list:
        list_mode(iam, tag_key, excluded)
    elif args.csv:
        csv_mode(iam, args.csv, tag_key)
    else:
        interactive_mode(iam, tag_key, excluded)

    print("\nDone.")


if __name__ == "__main__":
    main()
