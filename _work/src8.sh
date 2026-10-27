#!/bin/bash
grep -rn "func buildDynamicArgs\|func buildTemplateArgs\|func isDefaultCommand" /tmp/ndsrc --include=*.go
