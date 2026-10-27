#!/bin/bash
tail -c 4000 /tmp/ndlab/nd.log | tr -d '\0' | cat -v | tail -30
