package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

// RecordShieldRuleVersion 记录当前生效的规则输入版本；内容未变化时只更新规则条数。
func (s *Store) RecordShieldRuleVersion(ctx context.Context, version, sha256Hex string, ruleCount int) error {
	sha, err := hex.DecodeString(sha256Hex)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var id, currentVersion string
	var currentSHA []byte
	err = tx.QueryRow(ctx,
		`SELECT id::text, version, COALESCE(sha256, ''::bytea)
		 FROM shield.rule_versions WHERE source = 'crs' AND active
		 LIMIT 1`).Scan(&id, &currentVersion, &currentSHA)
	switch {
	case err == nil && currentVersion == version && bytes.Equal(currentSHA, sha):
		if _, err := tx.Exec(ctx,
			`UPDATE shield.rule_versions SET rule_count = $2 WHERE id = $1`, id, ruleCount); err != nil {
			return err
		}
		return tx.Commit(ctx)
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE shield.rule_versions SET active = false WHERE source = 'crs' AND active`); err != nil {
		return err
	}
	record := &models.ShieldRuleVersion{
		ID: uuid.NewString(), Source: "crs", Version: version, RuleCount: ruleCount, Active: true,
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO shield.rule_versions (id, source, version, sha256, rule_count, active)
		 VALUES ($1,$2,$3,$4,$5,true)`,
		record.ID, record.Source, record.Version, sha, record.RuleCount); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GetActiveShieldRuleVersion 返回当前生效的规则版本。
func (s *Store) GetActiveShieldRuleVersion(ctx context.Context) (*models.ShieldRuleVersion, error) {
	record := &models.ShieldRuleVersion{}
	var sha []byte
	if err := s.pool.QueryRow(ctx,
		`SELECT id::text, source, version, COALESCE(sha256, ''::bytea), rule_count, active, created_at
		 FROM shield.rule_versions WHERE source = 'crs' AND active LIMIT 1`).
		Scan(&record.ID, &record.Source, &record.Version, &sha, &record.RuleCount, &record.Active, &record.CreatedAt); err != nil {
		return nil, err
	}
	record.SHA256Hex = hex.EncodeToString(sha)
	return record, nil
}
