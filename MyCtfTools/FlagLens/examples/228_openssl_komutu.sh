#!/bin/bash
# yedek parolasini geri al
echo U2FsdGVkX19E9rH6GvxHqNOBbDr4UU7NBB4hXapAtHoJJyImuUBbe3wqtsSzn8BXUOxR+si8F6aLwNd+b8ql4A== | openssl enc -aes-256-cbc -d -a -pass pass:kedi_mamasi
