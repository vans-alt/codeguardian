#!/bin/sh
# One-time Kibana setup, run by the kibana-setup container:
# creates the "CodeGuardian logs" data view and two saved searches.
set -e
K=http://kibana:5601
H='kbn-xsrf: true'

echo "Waiting for Kibana..."
until curl -s "$K/api/status" | grep -q '"level":"available"'; do sleep 5; done

echo "Creating data view codeguardian-logs-*"
curl -s -X POST "$K/api/data_views/data_view" -H "$H" -H 'Content-Type: application/json' -d '{
  "override": true,
  "data_view": {"id": "codeguardian-logs", "title": "codeguardian-logs-*", "name": "CodeGuardian logs", "timeFieldName": "@timestamp"}
}' > /dev/null
curl -s -X POST "$K/api/data_views/default" -H "$H" -H 'Content-Type: application/json' \
  -d '{"data_view_id": "codeguardian-logs", "force": true}' > /dev/null

echo "Creating saved searches"
for s in "errors|CodeGuardian - errors|level : (ERROR or CRITICAL)" \
         "events|CodeGuardian - scan events|event_name : *"; do
  id=$(echo "$s" | cut -d'|' -f1); title=$(echo "$s" | cut -d'|' -f2); q=$(echo "$s" | cut -d'|' -f3)
  curl -s -X POST "$K/api/saved_objects/search/cg-$id?overwrite=true" -H "$H" -H 'Content-Type: application/json' -d "{
    \"attributes\": {\"title\": \"$title\", \"columns\": [\"service\", \"level\", \"message\", \"trace_id\", \"scan_id\"],
      \"sort\": [[\"@timestamp\", \"desc\"]],
      \"kibanaSavedObjectMeta\": {\"searchSourceJSON\": \"{\\\"query\\\":{\\\"query\\\":\\\"$q\\\",\\\"language\\\":\\\"kuery\\\"},\\\"filter\\\":[],\\\"indexRefName\\\":\\\"kibanaSavedObjectMeta.searchSourceJSON.index\\\"}\"}},
    \"references\": [{\"name\": \"kibanaSavedObjectMeta.searchSourceJSON.index\", \"type\": \"index-pattern\", \"id\": \"codeguardian-logs\"}]
  }" > /dev/null
done
echo "Kibana setup done: open Discover and choose 'CodeGuardian logs'"
