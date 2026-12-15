/** @file
  Strict EFI_HTTP_PROTOCOL HTTPS test client. No production parser is reused.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Protocol/Hash2.h>
#include <Protocol/ServiceBinding.h>
#include <Protocol/ShellParameters.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/HttpLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include "Validation.h"

#define RECEIVE_SIZE  4096
#define TIMEOUT_MS    30000

STATIC
VOID
EFIAPI
TokenComplete (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  *((volatile BOOLEAN *)Context) = TRUE;
}

STATIC
EFI_STATUS
WaitForToken (
  IN EFI_HTTP_PROTOCOL  *Http,
  IN EFI_HTTP_TOKEN     *Token,
  IN volatile BOOLEAN   *Complete,
  IN EFI_EVENT          Deadline
  )
{
  EFI_STATUS  Status;

  while (!*Complete) {
    Status = gBS->CheckEvent (Deadline);
    if (Status == EFI_SUCCESS) {
      return EFI_TIMEOUT;
    }

    if (Status != EFI_NOT_READY) {
      return Status;
    }

    Status = Http->Poll (Http);
    if (EFI_ERROR (Status) && (Status != EFI_NOT_READY)) {
      return Status;
    }

    gBS->Stall (1000);
  }

  Status = gBS->CheckEvent (Deadline);
  if (Status == EFI_SUCCESS) {
    return EFI_TIMEOUT;
  }

  return (Status == EFI_NOT_READY) ? Token->Status : Status;
}

STATIC
VOID
FreeHeaders (
  IN OUT EFI_HTTP_MESSAGE  *Message
  )
{
  HttpFreeHeaderFields (Message->Headers, Message->HeaderCount);
  Message->Headers     = NULL;
  Message->HeaderCount = 0;
}

EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_SHELL_PARAMETERS_PROTOCOL  *Arguments;
  EFI_SERVICE_BINDING_PROTOCOL   *HttpBinding;
  EFI_SERVICE_BINDING_PROTOCOL   *HashBinding;
  EFI_HTTP_PROTOCOL              *Http;
  EFI_HASH2_PROTOCOL             *Hash;
  EFI_HANDLE                     *Controllers;
  EFI_HANDLE                     HttpChild;
  EFI_HANDLE                     HashChild;
  EFI_HTTP_CONFIG_DATA           Config;
  EFI_HTTPv4_ACCESS_POINT        AccessPoint;
  EFI_HTTP_REQUEST_DATA          Request;
  EFI_HTTP_RESPONSE_DATA         Response;
  EFI_HTTP_HEADER                RequestHeaders[2];
  EFI_HTTP_MESSAGE               Message;
  EFI_HTTP_TOKEN                 Token;
  EFI_HASH2_OUTPUT               Digest;
  EFI_EVENT                      Deadline;
  EFI_STATUS                     Status;
  EFI_STATUS                     CleanupStatus;
  volatile BOOLEAN               Complete;
  UINTN                          ControllerCount;
  UINTN                          ControllerIndex;
  UINT64                         ParsedIndex;
  UINT64                         ExpectedSize;
  UINT64                         Received;
  UINT8                          ExpectedDigest[32];
  UINT8                          Buffer[RECEIVE_SIZE];
  CHAR8                          Host[256];
  CHAR16                         DigestText[65];
  CONST CHAR16                   *Url;
  CONST CHAR16                   *AuthorityEnd;
  CONST CHAR8                    *Stage;
  UINTN                          Index;
  UINTN                          HostLength;
  BOOLEAN                        Configured;
  BOOLEAN                        FirstResponse;

  HttpBinding   = NULL;
  HashBinding   = NULL;
  Http          = NULL;
  Hash          = NULL;
  Controllers   = NULL;
  HttpChild     = NULL;
  HashChild     = NULL;
  Deadline      = NULL;
  Configured    = FALSE;
  Received      = 0;
  Stage         = "arguments";
  DigestText[0] = L'\0';
  ZeroMem (&Token, sizeof (Token));
  ZeroMem (&Message, sizeof (Message));
  ZeroMem (&Response, sizeof (Response));
  ZeroMem (&Digest, sizeof (Digest));

  Status = gBS->HandleProtocol (
                  ImageHandle,
                  &gEfiShellParametersProtocolGuid,
                  (VOID **)&Arguments
                  );
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (Arguments->Argc != 5) {
    Print (L"Usage: HttpTest.efi <controller-index> <https-url> <bytes> <sha256>\n");
    Status = EFI_INVALID_PARAMETER;
    goto Done;
  }

  Status = HttpTestParseSize (Arguments->Argv[1], &ParsedIndex);
  if (EFI_ERROR (Status) || (ParsedIndex > MAX_UINTN)) {
    Status = EFI_INVALID_PARAMETER;
    goto Done;
  }

  ControllerIndex = (UINTN)ParsedIndex;
  Status          = HttpTestParseSize (Arguments->Argv[3], &ExpectedSize);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = HttpTestParseDigest (Arguments->Argv[4], ExpectedDigest);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Url = Arguments->Argv[2];
  if (StrnCmp (Url, L"https://", 8) != 0) {
    Status = EFI_INVALID_PARAMETER;
    goto Done;
  }

  AuthorityEnd = Url + 8;
  while ((*AuthorityEnd != L'\0') && (*AuthorityEnd != L'/')) {
    if ((*AuthorityEnd <= L' ') || (*AuthorityEnd > 0x7e) ||
        (*AuthorityEnd == L'@') || (*AuthorityEnd == L'?') ||
        (*AuthorityEnd == L'#'))
    {
      Status = EFI_INVALID_PARAMETER;
      goto Done;
    }

    AuthorityEnd++;
  }

  HostLength = (UINTN)(AuthorityEnd - (Url + 8));
  if ((HostLength == 0) || (HostLength >= sizeof (Host))) {
    Status = EFI_INVALID_PARAMETER;
    goto Done;
  }

  for (Index = 0; Index < HostLength; Index++) {
    Host[Index] = (CHAR8)Url[8 + Index];
  }

  Host[HostLength] = '\0';
  Stage            = "http-controller";
  Status           = gBS->LocateHandleBuffer (
                            ByProtocol,
                            &gEfiHttpServiceBindingProtocolGuid,
                            NULL,
                            &ControllerCount,
                            &Controllers
                            );
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (ControllerIndex >= ControllerCount) {
    Status = EFI_NOT_FOUND;
    goto Done;
  }

  Print (L"HTTP_TEST controller=%u handle=%p\n", ControllerIndex, Controllers[ControllerIndex]);
  Status = gBS->HandleProtocol (
                  Controllers[ControllerIndex],
                  &gEfiHttpServiceBindingProtocolGuid,
                  (VOID **)&HttpBinding
                  );
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = HttpBinding->CreateChild (HttpBinding, &HttpChild);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = gBS->HandleProtocol (HttpChild, &gEfiHttpProtocolGuid, (VOID **)&Http);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Stage  = "sha256-service";
  Status = gBS->LocateProtocol (&gEfiHash2ServiceBindingProtocolGuid, NULL, (VOID **)&HashBinding);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = HashBinding->CreateChild (HashBinding, &HashChild);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = gBS->HandleProtocol (HashChild, &gEfiHash2ProtocolGuid, (VOID **)&Hash);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = Hash->HashInit (Hash, &gEfiHashAlgorithmSha256Guid);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Stage  = "deadline";
  Status = gBS->CreateEvent (EVT_TIMER, TPL_CALLBACK, NULL, NULL, &Deadline);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = gBS->SetTimer (Deadline, TimerRelative, (UINT64)TIMEOUT_MS * 10000);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = gBS->CreateEvent (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, TokenComplete, (VOID *)&Complete, &Token.Event);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Stage = "configure";
  ZeroMem (&Config, sizeof (Config));
  ZeroMem (&AccessPoint, sizeof (AccessPoint));
  AccessPoint.UseDefaultAddress = TRUE;
  Config.HttpVersion            = HttpVersion11;
  Config.TimeOutMillisec        = TIMEOUT_MS;
  Config.AccessPoint.IPv4Node   = &AccessPoint;
  Status                        = Http->Configure (Http, &Config);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Configured = TRUE;
  Stage      = "request";
  ZeroMem (&Request, sizeof (Request));
  Request.Method               = HttpMethodGet;
  Request.Url                  = (CHAR16 *)Url;
  RequestHeaders[0].FieldName  = "Host";
  RequestHeaders[0].FieldValue = Host;
  RequestHeaders[1].FieldName  = "Connection";
  RequestHeaders[1].FieldValue = "close";
  Message.Data.Request         = &Request;
  Message.Headers              = RequestHeaders;
  Message.HeaderCount          = ARRAY_SIZE (RequestHeaders);
  Token.Message                = &Message;
  Token.Status                 = EFI_NOT_READY;
  Complete                     = FALSE;
  Print (L"HTTP_TEST begin url=%s expected_bytes=%Lu\n", Url, ExpectedSize);
  Status = Http->Request (Http, &Token);
  if (!EFI_ERROR (Status)) {
    Status = WaitForToken (Http, &Token, &Complete, Deadline);
  }

  // Request headers are caller-owned, unlike the response headers below.
  Message.Headers     = NULL;
  Message.HeaderCount = 0;
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  FirstResponse = TRUE;
  do {
    Stage = "response";
    ZeroMem (&Message, sizeof (Message));
    if (FirstResponse) {
      Message.Data.Response = &Response;
    }

    Message.Body       = Buffer;
    Message.BodyLength = sizeof (Buffer);
    Token.Status       = EFI_NOT_READY;
    Complete           = FALSE;
    Status             = Http->Response (Http, &Token);
    if (!EFI_ERROR (Status)) {
      Status = WaitForToken (Http, &Token, &Complete, Deadline);
    }

    if (EFI_ERROR (Status)) {
      goto Done;
    }

    if (FirstResponse) {
      Stage = "headers";
      if (Response.StatusCode != HTTP_STATUS_200_OK) {
        Status = EFI_HTTP_ERROR;
        goto Done;
      }

      Status = HttpTestCheckHeaders (Message.Headers, Message.HeaderCount, ExpectedSize);
      if (EFI_ERROR (Status)) {
        goto Done;
      }
    } else if (Message.HeaderCount != 0) {
      Stage  = "unexpected-headers";
      Status = EFI_PROTOCOL_ERROR;
      goto Done;
    }

    FreeHeaders (&Message);
    Stage  = "body";
    Status = HttpTestCheckBody (
               ExpectedSize,
               Received,
               Message.BodyLength,
               sizeof (Buffer),
               FirstResponse
               );
    if (EFI_ERROR (Status)) {
      goto Done;
    }

    if (Message.BodyLength != 0) {
      Status = Hash->HashUpdate (Hash, Buffer, Message.BodyLength);
      if (EFI_ERROR (Status)) {
        goto Done;
      }
    }

    Received     += Message.BodyLength;
    FirstResponse = FALSE;
  } while (Received < ExpectedSize);

  Stage = "sha256";
  if (ExpectedSize == 0) {
    Status = Hash->Hash (Hash, &gEfiHashAlgorithmSha256Guid, Buffer, 0, &Digest);
  } else {
    Status = Hash->HashFinal (Hash, &Digest);
  }

  if (EFI_ERROR (Status)) {
    goto Done;
  }

  for (Index = 0; Index < sizeof (ExpectedDigest); Index++) {
    UnicodeSPrint (&DigestText[Index * 2], 3 * sizeof (CHAR16), L"%02x", Digest.Sha256Hash[Index]);
  }

  if (CompareMem (ExpectedDigest, Digest.Sha256Hash, sizeof (ExpectedDigest)) != 0) {
    Status = EFI_CRC_ERROR;
    goto Done;
  }

  Stage = "complete";

Done:
  if (Configured) {
    CleanupStatus = Http->Configure (Http, NULL);
    if (EFI_ERROR (CleanupStatus)) {
      Print (L"HTTP_TEST cleanup=reset status=%r\n", CleanupStatus);
      // Do not unload code or stack-backed tokens still owned by the driver.
      Print (L"HTTP_TEST result=FAIL stage=cleanup-reset; reset the test VM\n");
      CpuDeadLoop ();
    }
  }

  FreeHeaders (&Message);
  if (Token.Event != NULL) {
    gBS->CloseEvent (Token.Event);
  }

  if (Deadline != NULL) {
    gBS->CloseEvent (Deadline);
  }

  if (HashChild != NULL) {
    CleanupStatus = HashBinding->DestroyChild (HashBinding, HashChild);
    if (EFI_ERROR (CleanupStatus)) {
      Print (L"HTTP_TEST cleanup=hash-child status=%r\n", CleanupStatus);
      if (!EFI_ERROR (Status)) {
        Stage  = "cleanup";
        Status = CleanupStatus;
      }
    }
  }

  if (HttpChild != NULL) {
    CleanupStatus = HttpBinding->DestroyChild (HttpBinding, HttpChild);
    if (EFI_ERROR (CleanupStatus)) {
      Print (L"HTTP_TEST cleanup=http-child status=%r\n", CleanupStatus);
      if (!EFI_ERROR (Status)) {
        Stage  = "cleanup";
        Status = CleanupStatus;
      }
    }
  }

  if (Controllers != NULL) {
    FreePool (Controllers);
  }

  Print (
    L"HTTP_TEST result=%a stage=%a status=%r http_enum=%u bytes=%Lu sha256=%s\n",
    EFI_ERROR (Status) ? "FAIL" : "PASS",
    Stage,
    Status,
    Response.StatusCode,
    Received,
    DigestText
    );
  return Status;
}
