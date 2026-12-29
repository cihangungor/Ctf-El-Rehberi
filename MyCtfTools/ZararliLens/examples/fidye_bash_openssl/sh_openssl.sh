#!/bin/bash
# yedekle
for f in *.txt; do
  openssl enc -aes-256-cbc -salt -in "$f" -out "$f.enc" -k "Nemrut_Dagi_2150"
  rm "$f"
done
