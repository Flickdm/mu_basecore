/** @file
  Independent assertions for the HTTPS integration-test client.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef HTTP_TEST_VALIDATION_H_
#define HTTP_TEST_VALIDATION_H_

#include <Uefi.h>
#include <Protocol/Http.h>

EFI_STATUS
HttpTestParseSize (
  IN CONST CHAR16  *Text,
  OUT UINT64       *Size
  );

EFI_STATUS
HttpTestParseDigest (
  IN CONST CHAR16  *Text,
  OUT UINT8        *Digest
  );

EFI_STATUS
HttpTestCheckHeaders (
  IN EFI_HTTP_HEADER  *Headers,
  IN UINTN            Count,
  IN UINT64           ExpectedSize
  );

EFI_STATUS
HttpTestCheckBody (
  IN UINT64   ExpectedSize,
  IN UINT64   Received,
  IN UINTN    Length,
  IN UINTN    Capacity,
  IN BOOLEAN  FirstResponse
  );

#endif
