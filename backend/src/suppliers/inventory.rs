use crate::crypto::{generate_token_id, PayloadCipher};
use crate::db::{Db, InventorySummaryRow};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardInventoryPayload {
    pub card_number: String,
    pub card_exp: String,
    pub card_cvc: String,
    pub billing_address: String,
    #[serde(default = "default_us")]
    pub country: String,
    pub amount_usd: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeAccountPayload {
    pub account_email: String,
    pub account_pass: String,
    #[serde(default)]
    pub notes: Option<String>,
}

fn default_us() -> String {
    "US".to_string()
}

pub fn card_sku(amount_usd: i32) -> String {
    format!("usd_{amount_usd}")
}

pub const CLAUDE_ACCOUNT_SKU: &str = "free_verified";

#[derive(Clone)]
pub struct InventoryPool {
    db: Db,
    cipher: PayloadCipher,
}

impl InventoryPool {
    pub fn new(db: Db, cipher: PayloadCipher) -> Self {
        Self { db, cipher }
    }

    pub async fn add_card(&self, card: &CardInventoryPayload) -> Result<String> {
        if !matches!(card.amount_usd, 5 | 10 | 20 | 50 | 100 | 200) {
            bail!("unsupported card amount_usd: {}", card.amount_usd);
        }
        if card.card_number.trim().len() < 12 || card.card_cvc.trim().len() < 3 {
            bail!("invalid card number or CVC");
        }
        let id = generate_token_id("inv");
        let json = serde_json::to_string(card)?;
        let enc = self.cipher.encrypt_str(&json)?;
        self.db
            .add_inventory_item(&id, "vectra_card", &card_sku(card.amount_usd), &enc)
            .await?;
        Ok(id)
    }

    pub async fn add_claude_account(&self, acct: &ClaudeAccountPayload) -> Result<String> {
        if acct.account_email.trim().is_empty() || acct.account_pass.trim().is_empty() {
            bail!("account_email and account_pass are required");
        }
        let id = generate_token_id("inv");
        let json = serde_json::to_string(acct)?;
        let enc = self.cipher.encrypt_str(&json)?;
        self.db
            .add_inventory_item(&id, "claude_account", CLAUDE_ACCOUNT_SKU, &enc)
            .await?;
        Ok(id)
    }

    pub async fn available_card_amounts(&self) -> Result<Vec<i32>> {
        let mut out = Vec::new();
        for amt in [5, 10, 20, 50, 100, 200] {
            if self
                .db
                .count_available_inventory("vectra_card", &card_sku(amt))
                .await?
                > 0
            {
                out.push(amt);
            }
        }
        Ok(out)
    }

    pub async fn has_available_claude_account(&self) -> Result<bool> {
        Ok(self
            .db
            .count_available_inventory("claude_account", CLAUDE_ACCOUNT_SKU)
            .await?
            > 0)
    }

    pub async fn reserve_card(
        &self,
        amount_usd: i32,
        order_id: &str,
        ttl_secs: i64,
    ) -> Result<Option<String>> {
        self.db
            .reserve_inventory_item("vectra_card", &card_sku(amount_usd), order_id, ttl_secs)
            .await
    }

    pub async fn reserve_claude_account(
        &self,
        order_id: &str,
        ttl_secs: i64,
    ) -> Result<Option<String>> {
        self.db
            .reserve_inventory_item("claude_account", CLAUDE_ACCOUNT_SKU, order_id, ttl_secs)
            .await
    }

    pub async fn claim_card(
        &self,
        preferred_id: Option<&str>,
        amount_usd: i32,
        order_id: &str,
    ) -> Result<Option<CardInventoryPayload>> {
        let Some(row) = self
            .db
            .claim_inventory_item(preferred_id, "vectra_card", &card_sku(amount_usd), order_id)
            .await?
        else {
            return Ok(None);
        };
        let plain = self
            .cipher
            .decrypt_str(&row.payload_enc)
            .context("failed to decrypt card inventory item")?;
        let parsed: CardInventoryPayload =
            serde_json::from_str(&plain).context("invalid card inventory JSON")?;
        Ok(Some(parsed))
    }

    pub async fn claim_claude_account(
        &self,
        preferred_id: Option<&str>,
        order_id: &str,
    ) -> Result<Option<ClaudeAccountPayload>> {
        let Some(row) = self
            .db
            .claim_inventory_item(preferred_id, "claude_account", CLAUDE_ACCOUNT_SKU, order_id)
            .await?
        else {
            return Ok(None);
        };
        let plain = self
            .cipher
            .decrypt_str(&row.payload_enc)
            .context("failed to decrypt claude inventory item")?;
        let parsed: ClaudeAccountPayload =
            serde_json::from_str(&plain).context("invalid claude inventory JSON")?;
        Ok(Some(parsed))
    }

    pub async fn summary(&self) -> Result<Vec<InventorySummaryRow>> {
        self.db.inventory_summary().await
    }
}
