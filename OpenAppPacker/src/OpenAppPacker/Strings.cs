namespace OpenAppPacker
{
    /// <summary>Every user-visible string, kept in one place so the UI text stays consistent.</summary>
    internal static class Strings
    {
        public const string ProductName = "OpenAppPacker";
        public const string Tagline = "Pack a Windows application and its files and registry into one executable.";
        public const string ProductDescription = "Packs a Windows application together with its files and registry entries into a single executable.";

        public const string BuildCaption = "Building the package...";
        public const string LoadingCaption = "Opening...";
        public const string SaveCaption = "Writing...";
        public const string SnapshotTakeCaption = "Capturing system snapshot...";
        public const string SnapshotDiffPrepareCaption = "Preparing the project...";
        public const string RegFileImportCaption = "Reading the registration file";
        public const string RegKeyImportCaption = "Importing registry key...";
        public const string ActiveXImportCaption = "Importing ActiveX registration data...";
        public const string RegAsmImportCaption = "Reading registry changes produced by RegAsm.exe...";
        public const string ActiveXSearchCaption = "Looking for ActiveX files...";

        public const string CaptionError = "Problem";
        public const string CaptionWarning = "Notice";

        public const string NoAccess = "Access was denied";
        public const string FolderNameInUse = "A folder with that name is already here.";
        public const string FileNameInUse = "A file with that name is already here.";
        public const string KeyNameInUse = "A registry key with that name is already here.";
        public const string ValueNameInUse = "A value with that name is already here.";
        public const string ValueNotValid = "(not a valid value)";
        public const string NeedWholeNumber = "Type a whole number.";
        public const string NeedDecimalDigits = "Use decimal digits only (0-9).";
        public const string StringIsNotHexadecimal = "Use hexadecimal digits only (0-9 and A-F).";

        public const string BuiltinFolderLocked = "Built-in folders keep their names.";
        public const string BuiltinKeyLocked = "Built-in registry keys keep their names.";
        public const string ExternalUnderEmbeddedNotAllowed = "A file stored inside the package cannot hold an external child entry.";
        public const string ValueUnderEmbeddedNotAllowed = "A value stored inside the package cannot live under an external entry.";

        // ---- registry editing -------------------------------------------------
        public const string RegKeyNameRequired = "Type a name for the key.";
        public const string RegKeyNameContainsSeparator = "A key name cannot contain a backslash. Add the subkey under its parent instead.";
        public const string RegKeyNameContainsControl = "A key name cannot contain control characters.";
        public const string RegValueNameRequired = "Type a name for the value. An empty name targets the key's default value, which you change with Modify on an existing default value.";
        public const string RegValueNotAnInteger = "That text is not a whole number.\r\n\r\nDetails:\r\n\"{0}\"";
        public const string RegValueOutOfRange = "The number does not fit in a {0}. Enter a whole number from 0 to {1}.";
        public const string RegValueBadHex =
            "The data is not valid hexadecimal. Write each byte as two hex digits separated by spaces, for example: 01 02 0A FF.";
        public const string RegValueRequiresKey = "Pick a registry key first.";
        public const string RegValueAddedLog = "Added value {0} [{1}] ({2})";
        public const string RegValueModifiedLog = "Updated value {0} [{1}] ({2})";
        public const string RegValueRemovedLog = "Removed value {0} [{1}]";
        public const string RegKeyAddedLog = "Added key {0}";
        public const string RegKeyRemovedLog = "Removed key {0}";
        public const string RegImportSummary = "Read {0} value(s), {1} removed key(s) and {2} removed value(s) from {3}.";
        public const string RegistrySettingsImportedWithCounts =
            "Read {0} value(s), {1} removed key(s) and {2} removed value(s).\n\n" +
            "The registry entries are now part of the project.\n\nOpen the Registry page to review them?";

        public const string SourceMissingKeepAnyway =
            "That file does not exist right now. Packing will try to read it when the build runs. Keep the path anyway?";

        public const string AskPickInputExe = "No source executable is selected. Choose one now?";
        public const string AskPickOutputExe =
            "No output path is set.\n\nClick Yes to use \"{0}\".\nClick No to pick a different file.\nClick Cancel to stop.";
        public const string AskCreateOutputFolder =
            "The output folder \"{0}\" does not exist.\n\nCreate it and continue the build?";
        public const string AskSaveBeforeSwitch = "This project has unsaved changes. Save them now?";
        public const string AskSaveBeforeClose = "This project has unsaved changes. Save before closing?";

        public const string AskLaunchOutput = "Launch \"{0}\" now?";
        public const string RegistryImportedPrompt =
            "The registry entries are now part of the project.\n\nOpen the Registry page to review them?";
        public const string RegistryView32 = "View: 32-bit";
        public const string RegistryView64 = "View: 64-bit";
        public const string RegistryEnable = "Use registry";
        public const string RegistryDisabledLog =
            "Registry: turned off for this project; no registry entries are passed to the packer.";

        public const string LogAllMessages = "All messages";
        public const string ListViewCategorized = "Added order";
        public const string ListViewAlphabetical = "A to Z";
        public const string ListViewPropertyPages = "Details pane";
        public const string RegValueListSortedLog = "Registry values reordered: {0}";

        public const string LogSummaryRule = "======= {0} warning(s), {1} error(s) =======";

        public const string AskRenameOutputForDotNet =
            "{0} is a .NET application.\n\nA packed .NET application is placed inside a container executable, which cannot use the same file name as the input assembly.\n\nClick Yes to set the output path to \"{1}\".\nClick No to choose another path.";
        public const string AskRenameOutputForVirtualEnv =
            "When the packed app runs in a virtual environment, the output file cannot share the input file's name.\n\nClick Yes to set the output path to \"{1}\".\nClick No to choose another path.";

        public const string AskEnableVirtualEnvForSectionRoom =
            "There is not enough room in the original executable for another section.\nTurn on \"Run in a virtual environment\" and try again?";

        public const string AboutTitle = "About " + ProductName;

        public const string HelpNotAvailable =
            "The user guide ships along with the documentation build and is not part of this build yet.";

        // ---- snapshots ---------------------------------------------------------

        public const string SnapshotFileFilter = "OpenAppPacker Snapshot (*.oasnap)|*.oasnap|All Files (*.*)|*.*";
        public const string SnapshotProjectFilter = "OpenAppPacker Project (*.oaproj)|*.oaproj|All Files (*.*)|*.*";

        public const string SnapshotSaveCaption = "Save system snapshot";
        public const string SnapshotOpenBeforeCaption = "Choose the BEFORE snapshot (taken before the installer ran)";
        public const string SnapshotOpenAfterCaption = "Choose the AFTER snapshot (taken after the installer ran)";
        public const string SnapshotCompareCaption = "Comparing snapshots...";
        public const string SnapshotCancelling = "Stopping...";
        public const string SnapshotCancel = "Cancel";

        public const string SnapshotProgressStarting = "Getting ready to record...";
        public const string SnapshotProgressFiles = "Walking the file system";
        public const string SnapshotProgressRegistry = "Reading registry keys";
        public const string SnapshotProgressWriting = "Saving the snapshot file...";
        public const string SnapshotProgressCounts =
            "files {0}   folders {1}   keys {2}   values {3}   skipped {4}";
        public const string SnapshotProgressCap = "cap {0}";

        public const string SnapshotSavedLog =
            "Snapshot saved to {0}: {1} files, {2} folders, {3} keys, {4} values, {5} skipped.";
        public const string SnapshotSkippedLog =
            "{0} item(s) were skipped or cut short. The snapshot lists each one with its reason, so the file never claims more coverage than it has.";
        public const string SnapshotCancelledLog = "Snapshot cancelled; no file was saved.";
        public const string SnapshotFailedLog = "Snapshot could not be completed: {0}";

        public const string SnapshotDiffTitle = "New Project From Snapshot Comparison";
        public const string SnapshotDiffIntro = "BEFORE: {0}\r\n         taken {1}\r\nAFTER:  {2}\r\n         taken {3}";
        public const string SnapshotDiffCounts =
            "Added:    {0} file(s), {1} folder(s), {2} registry key(s), {3} registry value(s)\r\n" +
            "Changed:  {4} file(s) (listed only), {5} registry value(s) (recreated)\r\n" +
            "Removed:  {6} file(s), {7} registry value(s) (listed only)";
        public const string SnapshotDiffBytes = "Added file data: {0} bytes";
        public const string SnapshotDiffBiggest = "Largest additions:";
        public const string SnapshotDiffNone = "(none)";
        public const string SnapshotDiffConfirm = "Build a new project from these differences? The open project will be replaced.";
        public const string SnapshotDiffCreatedLog = "Project built from the snapshot comparison: {0}.";
        public const string SnapshotDiffEmpty = "No additions were found in the comparison, so there is nothing to build a project from.";
        public const string SnapshotDiffScopeWarning =
            "The two snapshots were taken with different scopes. An item can look new simply because the BEFORE capture never looked at that location.";
        public const string SnapshotDiffScopeWarningLog =
            "Warning: the snapshots use different scopes ({0} vs {1}); the comparison may list additions that were already there.";
        public const string SnapshotDiffLoadFailed = "Could not read the snapshot: {0}";
        public const string SnapshotDiffCancelledLog = "Snapshot comparison cancelled; the project was left as it was.";

        public const string SnapshotDiffSummaryTitle = "Snapshot comparison";
        public const string SnapshotDiffSummaryCreate = "Create project";
        public const string SnapshotDiffSummaryCancel = "Cancel";
        public const string SnapshotDiffUnreproducible =
            "{0} registry value(s) will be left out: unsupported type or larger than the {1}-byte embed limit.";
        public const string SnapshotDiffTruncatedWarning =
            "One or both snapshots stopped at an entry cap, so additions past the cut are not included here.";
        public const string SnapshotDiffSizeHeader = "Size";
        public const string SnapshotDiffPathHeader = "Path";

    }
}
