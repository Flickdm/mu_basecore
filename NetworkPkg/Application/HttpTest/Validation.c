/** @file
  Strict fixed-length response assertions, independent of HttpLib's parser.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "Validation.h"

EFI_STATUS
HttpTestParseSize (
  IN CONST CHAR16  *Text,
  OUT UINT64       *Size
  )
{
  UINT64  Value;
  UINTN   Digit;

  if ((Text == NULL) || (Size == NULL) || (*Text == L'\0')) {
    return EFI_INVALID_PARAMETER;
  }

  Value = 0;
  while (*Text != L'\0') {
    if ((*Text < L'0') || (*Text > L'9')) {
      return EFI_INVALID_PARAMETER;
    }

    Digit = *Text++ - L'0';
    if (Value > (MAX_UINT64 - Digit) / 10) {
      return EFI_INVALID_PARAMETER;
    }

    Value = (Value * 10) + Digit;
  }

  *Size = Value;
  return EFI_SUCCESS;
}

EFI_STATUS
HttpTestParseDigest (
  IN CONST CHAR16  *Text,
  OUT UINT8        *Digest
  )
{
  UINTN   Index;
  UINT8   Digit;
  CHAR16  Character;

  if ((Text == NULL) || (Digest == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  for (Index = 0; Index < 64; Index++) {
    Character = Text[Index];
    if ((Character >= L'0') && (Character <= L'9')) {
      Digit = (UINT8)(Character - L'0');
    } else if ((Character >= L'a') && (Character <= L'f')) {
      Digit = (UINT8)(Character - L'a' + 10);
    } else if ((Character >= L'A') && (Character <= L'F')) {
      Digit = (UINT8)(Character - L'A' + 10);
    } else {
      return EFI_INVALID_PARAMETER;
    }

    if ((Index & 1) == 0) {
      Digest[Index / 2] = (UINT8)(Digit << 4);
    } else {
      Digest[Index / 2] |= Digit;
    }
  }

  return (Text[64] == L'\0') ? EFI_SUCCESS : EFI_INVALID_PARAMETER;
}

STATIC
BOOLEAN
HeaderNameEquals (
  IN CONST CHAR8  *Left,
  IN CONST CHAR8  *Right
  )
{
  CHAR8  Character;

  while (*Left != '\0') {
    Character = *Left++;
    if ((Character >= 'A') && (Character <= 'Z')) {
      Character = (CHAR8)(Character - 'A' + 'a');
    }

    if (Character != *Right++) {
      return FALSE;
    }
  }

  return *Right == '\0';
}

EFI_STATUS
HttpTestCheckHeaders (
  IN EFI_HTTP_HEADER  *Headers,
  IN UINTN            Count,
  IN UINT64           ExpectedSize
  )
{
  UINTN        Index;
  UINTN        Digit;
  UINT64       Length;
  CONST CHAR8  *Value;
  BOOLEAN      Found;

  if ((Headers == NULL) && (Count != 0)) {
    return EFI_PROTOCOL_ERROR;
  }

  Found = FALSE;
  for (Index = 0; Index < Count; Index++) {
    if ((Headers[Index].FieldName == NULL) || (Headers[Index].FieldValue == NULL)) {
      return EFI_PROTOCOL_ERROR;
    }

    if (HeaderNameEquals (Headers[Index].FieldName, "transfer-encoding")) {
      return EFI_UNSUPPORTED;
    }

    if (!HeaderNameEquals (Headers[Index].FieldName, "content-length")) {
      continue;
    }

    if (Found) {
      return EFI_PROTOCOL_ERROR;
    }

    Found  = TRUE;
    Value  = Headers[Index].FieldValue;
    Length = 0;
    while ((*Value == ' ') || (*Value == '\t')) {
      Value++;
    }

    if ((*Value < '0') || (*Value > '9')) {
      return EFI_PROTOCOL_ERROR;
    }

    while ((*Value >= '0') && (*Value <= '9')) {
      Digit = *Value++ - '0';
      if (Length > (MAX_UINT64 - Digit) / 10) {
        return EFI_PROTOCOL_ERROR;
      }

      Length = (Length * 10) + Digit;
    }

    while ((*Value == ' ') || (*Value == '\t')) {
      Value++;
    }

    if ((*Value != '\0') || (Length != ExpectedSize)) {
      return EFI_PROTOCOL_ERROR;
    }
  }

  return Found ? EFI_SUCCESS : EFI_UNSUPPORTED;
}

EFI_STATUS
HttpTestCheckBody (
  IN UINT64   ExpectedSize,
  IN UINT64   Received,
  IN UINTN    Length,
  IN UINTN    Capacity,
  IN BOOLEAN  FirstResponse
  )
{
  if ((Received > ExpectedSize) || (Length > Capacity) ||
      (Length > ExpectedSize - Received))
  {
    return EFI_BAD_BUFFER_SIZE;
  }

  if ((Length == 0) && (Received != ExpectedSize) && !FirstResponse) {
    return EFI_NO_RESPONSE;
  }

  return EFI_SUCCESS;
}
