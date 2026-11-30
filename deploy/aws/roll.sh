#!/usr/bin/env bash
# Rolls one ECS service to a new image, per the deploy contract in opsagent-infra's README:
# take the latest task definition revision, replace the image of every container that runs brain
# (api and scheduler share the task since lean hosting), register it, update the service.
#   roll.sh <service> <image> [--migrate]   (--migrate: run `db migrate` first, on opsagent-migrate)
set -euo pipefail
service="${1:?usage: roll.sh <service> <image> [--migrate]}" image="${2:?image}" migrate="${3:-}"
cluster="opsagent"

# Registers the latest revision of `$1` with brain's image swapped in; prints the new ARN.
register() {
  # Only the fields RegisterTaskDefinition accepts; the rest of the description is read-only.
  aws ecs describe-task-definition --task-definition "$1" --query taskDefinition |
    jq --arg image "$image" '{family, taskRoleArn, executionRoleArn, networkMode, containerDefinitions,
      requiresCompatibilities, cpu, memory, runtimePlatform, volumes}
      | .containerDefinitions |= map(if (.image | test("/opsagent-brain:")) then .image = $image else . end)' >taskdef.json
  aws ecs register-task-definition --cli-input-json file://taskdef.json \
    --query taskDefinition.taskDefinitionArn --output text
}

if [[ $migrate == --migrate ]]; then
  # Its own family: the api task would also start a scheduler, Valkey and a tunnel connector.
  marn="$(register opsagent-migrate)"
  echo "registered $marn"
  net="$(aws ecs describe-services --cluster "$cluster" --services "$service" \
    --query 'services[0].networkConfiguration' --output json)"
  task="$(aws ecs run-task --cluster "$cluster" --task-definition "$marn" --launch-type FARGATE \
    --network-configuration "$net" --query 'tasks[0].taskArn' --output text)"
  echo "migrating in $task"
  aws ecs wait tasks-stopped --cluster "$cluster" --tasks "$task"
  code="$(aws ecs describe-tasks --cluster "$cluster" --tasks "$task" --query 'tasks[0].containers[0].exitCode' --output text)"
  # A failed migration stops the deploy before any service rolls.
  [[ $code == 0 ]] || { echo "db migrate exited $code; see log group /opsagent/prod/api, stream prefix migrate" >&2; exit 1; }
fi

arn="$(register "opsagent-$service")"
echo "registered $arn"
aws ecs update-service --cluster "$cluster" --service "$service" --task-definition "$arn" \
  --query 'service.deployments[0].rolloutState' --output text
