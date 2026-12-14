#pragma once

static inline UNICODE_STRING getFilename(UNICODE_STRING path)
{

    UNICODE_STRING filename = { 0 };
    USHORT lastSlashIndex = 0;
    USHORT charCount = path.Length / sizeof(WCHAR);
    BOOLEAN foundSlash = FALSE;

    for (USHORT i = charCount; i > 0; i--) {
        if (path.Buffer[i - 1] == L'\\') {
            lastSlashIndex = i;
            foundSlash = TRUE;
            break;
        }
    }

    if (foundSlash) {
        filename.Buffer = &path.Buffer[lastSlashIndex];
        filename.Length = path.Length - (USHORT)(lastSlashIndex * sizeof(WCHAR));
        filename.MaximumLength = path.MaximumLength - (USHORT)(lastSlashIndex * sizeof(WCHAR));
    }
    else {
        filename = path;
    }


    return filename;

}