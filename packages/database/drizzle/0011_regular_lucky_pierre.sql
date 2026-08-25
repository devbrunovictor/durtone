CREATE TABLE "blocked_ips" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" uuid NOT NULL,
	"ip" varchar(64) NOT NULL,
	"reason" varchar(64) DEFAULT 'honeypot' NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "honeytoken_events" (
	"token_hash" varchar(64) PRIMARY KEY NOT NULL,
	"tenant_id" uuid NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"hit_count" integer DEFAULT 1 NOT NULL
);
--> statement-breakpoint
ALTER TABLE "configs" ADD COLUMN "honeypot_mode" varchar(16) DEFAULT 'dynamic' NOT NULL;--> statement-breakpoint
ALTER TABLE "configs" ADD COLUMN "honeypot_static_template" jsonb;--> statement-breakpoint
ALTER TABLE "configs" ADD COLUMN "ip_block_ttl_seconds" integer DEFAULT 86400 NOT NULL;--> statement-breakpoint
ALTER TABLE "endpoints" ADD COLUMN "response_shape" jsonb DEFAULT '{}'::jsonb NOT NULL;--> statement-breakpoint
ALTER TABLE "blocked_ips" ADD CONSTRAINT "blocked_ips_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "honeytoken_events" ADD CONSTRAINT "honeytoken_events_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "blocked_ips_tenant_ip_unique" ON "blocked_ips" USING btree ("tenant_id","ip");