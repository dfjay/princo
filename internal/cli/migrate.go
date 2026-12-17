package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/dfjay/princo/internal/config"
)

func newMigrateCommand(global *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Print one v1 config using the current field names",
		Long: `Print the updated YAML without modifying files or opening the secret store.
Run once per file. Aliases are expanded and formatting may change. The
output still contains any inline credentials; keep it private.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(global.ConfigPaths) != 1 {
				return fmt.Errorf("migrate takes one --config at a time; keep each output beside its input")
			}
			data, err := os.ReadFile(global.configPath())
			if err != nil {
				return err
			}
			out, err := config.Migrate(data)
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(out)
			return err
		},
	}
}
