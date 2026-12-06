package io.rootl.cli;

import io.rootl.application.info.ApplicationMetadata;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Parameters;

/** CLI adapter for RootL Ark (.rootl) secure multimedia containers. */
@Command(
        name = "rootl",
        mixinStandardHelpOptions = true,
        version = ApplicationMetadata.PRODUCT_NAME + " " + ApplicationMetadata.FORMAT_VERSION,
        description = "RootL Ark — Secure Multimedia Container (.rootl)",
        subcommands = {
                RootlArkCli.CreateCommand.class,
                RootlArkCli.OpenCommand.class,
                RootlArkCli.AddCommand.class,
                RootlArkCli.ListCommand.class,
                RootlArkCli.InfoCommand.class,
                RootlArkCli.ExtractCommand.class,
                RootlArkCli.ExtractAllCommand.class,
                RootlArkCli.RemoveCommand.class,
                RootlArkCli.VerifyCommand.class,
                RootlArkCli.PasswordCommand.class,
                CommandLine.HelpCommand.class
        }
)
public final class RootlArkCli implements Callable<Integer> {
    @Override
    public Integer call() {
        CommandLine.usage(this, System.out);
        return 0;
    }

    public static void main(String[] args) {
        int exitCode = new CommandLine(new RootlArkCli()).execute(args);
        System.exit(exitCode);
    }

    private static int notImplementedYet(String commandName) {
        System.err.printf("%s: command '%s' is scaffolded for Phase 5.%n",
                ApplicationMetadata.PRODUCT_NAME, commandName);
        return 2;
    }

    @Command(name = "create", description = "Create a new .rootl container")
    static final class CreateCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Override
        public Integer call() {
            return notImplementedYet("create");
        }
    }

    @Command(name = "open", description = "Authenticate and open an existing .rootl container")
    static final class OpenCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Override
        public Integer call() {
            return notImplementedYet("open");
        }
    }

    @Command(name = "add", description = "Add files or directories to a .rootl container")
    static final class AddCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Parameters(index = "1..*", description = "Files or directories to add")
        String[] inputs;

        @Override
        public Integer call() {
            return notImplementedYet("add");
        }
    }

    @Command(name = "list", description = "List encrypted objects stored in a .rootl container")
    static final class ListCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Override
        public Integer call() {
            return notImplementedYet("list");
        }
    }

    @Command(name = "info", description = "Inspect container header and summary information")
    static final class InfoCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Override
        public Integer call() {
            return notImplementedYet("info");
        }
    }

    @Command(name = "extract", description = "Extract an individual object from a .rootl container")
    static final class ExtractCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Parameters(index = "1", description = "Object path inside the container")
        String objectPath;

        @Override
        public Integer call() {
            return notImplementedYet("extract");
        }
    }

    @Command(name = "extract-all", description = "Extract all objects into a destination directory")
    static final class ExtractAllCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Parameters(index = "1", description = "Destination directory")
        String destination;

        @Override
        public Integer call() {
            return notImplementedYet("extract-all");
        }
    }

    @Command(name = "remove", description = "Remove an object from a .rootl container")
    static final class RemoveCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Parameters(index = "1", description = "Object path inside the container")
        String objectPath;

        @Override
        public Integer call() {
            return notImplementedYet("remove");
        }
    }

    @Command(name = "verify", description = "Verify container structural and Merkle integrity")
    static final class VerifyCommand implements Callable<Integer> {
        @Parameters(index = "0", description = "Path to the .rootl container file")
        String container;

        @Override
        public Integer call() {
            return notImplementedYet("verify");
        }
    }

    @Command(
            name = "password",
            description = "Manage container master password",
            subcommands = {PasswordCommand.ChangeCommand.class}
    )
    static final class PasswordCommand implements Callable<Integer> {
        @Override
        public Integer call() {
            CommandLine.usage(this, System.out);
            return 0;
        }

        @Command(name = "change", description = "Change container master password (re-wrap DEK)")
        static final class ChangeCommand implements Callable<Integer> {
            @Parameters(index = "0", description = "Path to the .rootl container file")
            String container;

            @Override
            public Integer call() {
                return notImplementedYet("password change");
            }
        }
    }
}
