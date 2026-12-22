TEST_DSN ?= host=127.0.0.1 port=5432 user=ofc_app password=dev_ofc_app_123 dbname=ofc_user_service sslmode=disable

.PHONY: run test test-integration cover check

run:
	go run .

test:
	go test -count=1 ./...

test-integration: export OFC_TEST_DATABASE_DSN = $(TEST_DSN)
test-integration:
	go test -count=1 -v ./service -run 'GetPending|Integration'

cover: export OFC_TEST_DATABASE_DSN = $(TEST_DSN)
cover:
	go test -count=1 -coverpkg=./service,./handlers,./models,./utils -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

check:
	go fmt ./...
	go vet ./...
	go test -count=1 ./...
