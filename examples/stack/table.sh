#!/bin/sh
# Make session's table in DynamoDB Local: pk and sk binary, time to live on ttl. It is safe to run again.
set -eu

call() {
  # DynamoDB Local wants the Authorization header and does not verify it.
  curl -sS --fail-with-body -o /dev/null -X POST http://127.0.0.1:8000 \
    -H "X-Amz-Target: DynamoDB_20120810.$1" -H 'Content-Type: application/x-amz-json-1.0' \
    -H 'Authorization: AWS4-HMAC-SHA256 Credential=local/20000101/eu-west-1/dynamodb/aws4_request, SignedHeaders=host, Signature=0' \
    -d "$2"
}

call CreateTable '{"TableName":"session","BillingMode":"PAY_PER_REQUEST",
  "AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"B"},{"AttributeName":"sk","AttributeType":"B"}],
  "KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"sk","KeyType":"RANGE"}]}' ||
  call DescribeTable '{"TableName":"session"}'
call UpdateTimeToLive '{"TableName":"session","TimeToLiveSpecification":{"AttributeName":"ttl","Enabled":true}}' || true
