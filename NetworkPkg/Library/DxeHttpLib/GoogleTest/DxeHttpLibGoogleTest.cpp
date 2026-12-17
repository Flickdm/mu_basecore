/** @file
  Host-based unit tests for the DxeHttpLib message-body parser.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Library/GoogleTestLib.h>

extern "C" {
  #include <Uefi.h>
  #include <Library/HttpLib.h>
}

namespace {
class HttpMessageParserTest : public ::testing::Test {
protected:
  VOID *Parser         = NULL;
  UINTN DataBytes      = 0;
  UINTN CompleteEvents = 0;

  static EFI_STATUS EFIAPI
  Callback (
    HTTP_BODY_PARSE_EVENT  EventType,
    CHAR8                  *Data,
    UINTN                  Length,
    VOID                   *Context
    )
  {
    HttpMessageParserTest  *Test = static_cast<HttpMessageParserTest *>(Context);

    if (EventType == BodyParseEventOnData) {
      Test->DataBytes += Length;
    } else if (EventType == BodyParseEventOnComplete) {
      Test->CompleteEvents++;
    }

    return EFI_SUCCESS;
  }

  EFI_STATUS
  Init (
    EFI_HTTP_METHOD       Method,
    EFI_HTTP_STATUS_CODE  StatusCode,
    CHAR8                 *Name,
    CHAR8                 *Value
    )
  {
    EFI_HTTP_HEADER  Header = { Name, Value };

    return HttpInitMsgParser (Method, StatusCode, 1, &Header, Callback, this, &Parser);
  }

  void
  TearDown (
    ) override
  {
    if (Parser != NULL) {
      HttpFreeMsgParser (Parser);
    }
  }
};

TEST_F (HttpMessageParserTest, ZeroContentLengthIsCompleteWithoutBodyBytes) {
  UINTN  Length;

  ASSERT_EQ (Init (HttpMethodGet, HTTP_STATUS_200_OK, (CHAR8 *)"Content-Length", (CHAR8 *)"0"), EFI_SUCCESS);
  EXPECT_TRUE (HttpIsMessageComplete (Parser));
  ASSERT_EQ (HttpGetEntityLength (Parser, &Length), EFI_SUCCESS);
  EXPECT_EQ (Length, (UINTN)0);
}

TEST_F (HttpMessageParserTest, ZeroContentLengthErrorResponseIsComplete) {
  ASSERT_EQ (Init (HttpMethodGet, HTTP_STATUS_404_NOT_FOUND, (CHAR8 *)"Content-Length", (CHAR8 *)"0"), EFI_SUCCESS);
  EXPECT_TRUE (HttpIsMessageComplete (Parser));
}

TEST_F (HttpMessageParserTest, NonZeroContentLengthCompletesAfterExactBody) {
  CHAR8  Body[] = "hello";

  ASSERT_EQ (Init (HttpMethodGet, HTTP_STATUS_200_OK, (CHAR8 *)"Content-Length", (CHAR8 *)"5"), EFI_SUCCESS);
  EXPECT_FALSE (HttpIsMessageComplete (Parser));
  ASSERT_EQ (HttpParseMessageBody (Parser, 2, Body), EFI_SUCCESS);
  EXPECT_FALSE (HttpIsMessageComplete (Parser));
  ASSERT_EQ (HttpParseMessageBody (Parser, 3, Body + 2), EFI_SUCCESS);
  EXPECT_TRUE (HttpIsMessageComplete (Parser));
  EXPECT_EQ (DataBytes, (UINTN)5);
  EXPECT_EQ (CompleteEvents, (UINTN)1);
}

TEST_F (HttpMessageParserTest, ChunkedResponseIsNotCompleteBeforeBody) {
  ASSERT_EQ (Init (HttpMethodGet, HTTP_STATUS_200_OK, (CHAR8 *)"Transfer-Encoding", (CHAR8 *)"chunked"), EFI_SUCCESS);
  EXPECT_FALSE (HttpIsMessageComplete (Parser));
}

TEST_F (HttpMessageParserTest, ChunkedEncodingOverridesZeroContentLength) {
  EFI_HTTP_HEADER  Headers[] = {
    { (CHAR8 *)"Transfer-Encoding", (CHAR8 *)"chunked" },
    { (CHAR8 *)"Content-Length",    (CHAR8 *)"0"       }
  };

  ASSERT_EQ (HttpInitMsgParser (HttpMethodGet, HTTP_STATUS_200_OK, 2, Headers, Callback, this, &Parser), EFI_SUCCESS);
  EXPECT_FALSE (HttpIsMessageComplete (Parser));
}

TEST_F (HttpMessageParserTest, HeadResponseIsCompleteRegardlessOfContentLength) {
  ASSERT_EQ (Init (HttpMethodHead, HTTP_STATUS_200_OK, (CHAR8 *)"Content-Length", (CHAR8 *)"5"), EFI_SUCCESS);
  EXPECT_TRUE (HttpIsMessageComplete (Parser));
}
} // namespace

int
main (
  int   argc,
  char  *argv[]
  )
{
  testing::InitGoogleTest (&argc, argv);
  return RUN_ALL_TESTS ();
}
