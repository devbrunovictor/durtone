ALTER TABLE "endpoints" ADD COLUMN "response_content_type" text;--> statement-breakpoint
ALTER TABLE "endpoints" ADD COLUMN "security_headers" jsonb;--> statement-breakpoint