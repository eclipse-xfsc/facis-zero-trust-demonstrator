#!/bin/sh
# usage: podgen.sh <short-name> <image> [extra-json-for-container] [extra-json-for-podspec]
n=$1; img=$2; cx=${3:-'{}'}; px=${4:-'{}'}
jq -n --arg n "$n" --arg img "$img" --argjson cx "$cx" --argjson px "$px" '{
 apiVersion:"v1",kind:"Pod",
 metadata:{name:("ztd-ic-"+$n),namespace:"ztd-imagecheck",labels:{"sidecar.istio.io/inject":"false","app.kubernetes.io/part-of":"ztd-imagecheck"}},
 spec:({automountServiceAccountToken:false,enableServiceLinks:false,restartPolicy:"Never",terminationGracePeriodSeconds:5,
   containers:[({name:$n,image:$img,securityContext:{allowPrivilegeEscalation:false,seccompProfile:{type:"RuntimeDefault"}}} + $cx)]} + $px)}'
