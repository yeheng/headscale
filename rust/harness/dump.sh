#!/bin/sh
# `app record --db-dump`: print the database state after each request, so a
# case also pins down what the server wrote, not only what it answered.
set -eu

sqlite3 db.sqlite .dump
