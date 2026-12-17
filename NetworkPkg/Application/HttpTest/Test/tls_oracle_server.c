/** @file
  Private TLS test server that records the wire-level TLS handshake for
  conformance checks, and serves fixed HTTP/1.1 responses from a directory.

  Handshake messages, alerts and record types are captured from OpenSSL's
  message callback, so the evidence reflects the bytes exchanged with the
  client rather than OpenSSL's own negotiation summary.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define CONTROL_OFFSET  16384

typedef struct {
  char      *Data;
  size_t    Length;
  size_t    Capacity;
} BUFFER;

static BUFFER  mEvents;
static BUFFER  mClientHellos;
static BUFFER  mServerHellos;
static int     mCertificateVerifyScheme = -1;
static int     mHelloRetryPending       = 0;

static const unsigned char  mHrrRandom[32] = {
  0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
  0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};

static void
Append (
  BUFFER      *Buffer,
  const char  *Format,
  ...
  )
{
  va_list  Args;
  int      Needed;

  for ( ; ;) {
    va_start (Args, Format);
    Needed = vsnprintf (Buffer->Data + Buffer->Length, Buffer->Capacity - Buffer->Length, Format, Args);
    va_end (Args);
    if ((Needed >= 0) && ((size_t)Needed < Buffer->Capacity - Buffer->Length)) {
      Buffer->Length += (size_t)Needed;
      return;
    }

    Buffer->Capacity = (Buffer->Capacity * 2) + (size_t)Needed + 256;
    Buffer->Data     = realloc (Buffer->Data, Buffer->Capacity);
    if (Buffer->Data == NULL) {
      abort ();
    }
  }
}

static void
Separator (
  BUFFER  *Buffer
  )
{
  if (Buffer->Length != 0) {
    Append (Buffer, ",");
  }
}

static unsigned
Get16 (
  const unsigned char  *Data
  )
{
  return ((unsigned)Data[0] << 8) | Data[1];
}

static void
AppendU16List (
  BUFFER               *Out,
  const unsigned char  *Data,
  size_t               Length
  )
{
  Append (Out, "[");
  for (size_t Index = 0; Index + 1 < Length; Index += 2) {
    Append (Out, "%s%u", Index ? "," : "", Get16 (Data + Index));
  }

  Append (Out, "]");
}

static int
ParseExtensions (
  const unsigned char  *Data,
  size_t               Length,
  int                  IsClientHello,
  BUFFER               *Out
  )
{
  size_t  Offset = 0;
  BUFFER  Types  = { 0 };

  Append (&Types, "");
  while (Offset + 4 <= Length) {
    unsigned             Type = Get16 (Data + Offset);
    size_t               Size = Get16 (Data + Offset + 2);
    const unsigned char  *Ext = Data + Offset + 4;

    if (Offset + 4 + Size > Length) {
      free (Types.Data);
      return -1;
    }

    Separator (&Types);
    Append (&Types, "%u", Type);

    if ((Type == 43) && IsClientHello && (Size >= 1)) {
      Append (Out, ",\"supported_versions\":");
      AppendU16List (Out, Ext + 1, Ext[0] <= Size - 1 ? Ext[0] : Size - 1);
    } else if (Type == 43) {
      Append (Out, ",\"selected_version\":%u", Size >= 2 ? Get16 (Ext) : 0);
    } else if ((Type == 10) && (Size >= 2)) {
      Append (Out, ",\"supported_groups\":");
      AppendU16List (Out, Ext + 2, Size - 2);
    } else if ((Type == 13) && (Size >= 2)) {
      Append (Out, ",\"signature_algorithms\":");
      AppendU16List (Out, Ext + 2, Size - 2);
    } else if ((Type == 50) && (Size >= 2)) {
      Append (Out, ",\"signature_algorithms_cert\":");
      AppendU16List (Out, Ext + 2, Size - 2);
    } else if ((Type == 51) && IsClientHello && (Size >= 2)) {
      size_t  Inner = 2;

      Append (Out, ",\"key_shares\":[");
      while (Inner + 4 <= Size) {
        unsigned  Group     = Get16 (Ext + Inner);
        size_t    ShareSize = Get16 (Ext + Inner + 2);

        Append (Out, "%s{\"group\":%u,\"length\":%zu}", Inner == 2 ? "" : ",", Group, ShareSize);
        Inner += 4 + ShareSize;
      }

      Append (Out, "]");
    } else if (Type == 51) {
      Append (Out, ",\"key_share_group\":%u", Size >= 2 ? Get16 (Ext) : 0);
      if (Size >= 4) {
        Append (Out, ",\"key_share_length\":%u", Get16 (Ext + 2));
      }
    } else if ((Type == 44) && (Size >= 2)) {
      Append (Out, ",\"cookie_length\":%u", Get16 (Ext));
    } else if (Type == 0) {
      Append (Out, ",\"server_name_length\":%zu", Size);
    } else if ((Type == 45) && (Size >= 1)) {
      Append (Out, ",\"psk_key_exchange_modes\":[");
      for (size_t Index = 1; Index < Size && Index <= Ext[0]; Index++) {
        Append (Out, "%s%u", Index == 1 ? "" : ",", Ext[Index]);
      }

      Append (Out, "]");
    }

    Offset += 4 + Size;
  }

  Append (Out, ",\"extensions\":[%s]", Types.Data);
  free (Types.Data);
  return Offset == Length ? 0 : -1;
}

static void
RecordClientHello (
  const unsigned char  *Body,
  size_t               Length
  )
{
  BUFFER  Out    = { 0 };
  size_t  Offset = 34;
  size_t  Size;

  if (Length < 35) {
    return;
  }

  Append (&Out, "{\"legacy_version\":%u", Get16 (Body));
  Size = Body[Offset++];
  Append (&Out, ",\"session_id_length\":%zu", Size);
  Offset += Size;
  if (Offset + 2 > Length) {
    goto Done;
  }

  Size = Get16 (Body + Offset);
  Append (&Out, ",\"cipher_suites\":");
  AppendU16List (&Out, Body + Offset + 2, Size);
  Offset += 2 + Size;
  if (Offset + 1 > Length) {
    goto Done;
  }

  Size = Body[Offset++];
  Append (&Out, ",\"compression_methods\":[");
  for (size_t Index = 0; Index < Size && Offset + Index < Length; Index++) {
    Append (&Out, "%s%u", Index ? "," : "", Body[Offset + Index]);
  }

  Append (&Out, "]");
  Offset += Size;
  if (Offset + 2 <= Length) {
    Size = Get16 (Body + Offset);
    if (ParseExtensions (Body + Offset + 2, (Size <= Length - Offset - 2) ? Size : Length - Offset - 2, 1, &Out) != 0) {
      Append (&Out, ",\"malformed_extensions\":true");
    }
  }

Done:
  Append (&Out, "}");
  Separator (&mClientHellos);
  Append (&mClientHellos, "%s", Out.Data);
  free (Out.Data);
}

static void
RecordServerHello (
  const unsigned char  *Body,
  size_t               Length
  )
{
  BUFFER  Out    = { 0 };
  size_t  Offset = 34;
  size_t  Size;

  if (Length < 38) {
    return;
  }

  Append (&Out, "{\"hello_retry_request\":%s", memcmp (Body + 2, mHrrRandom, 32) == 0 ? "true" : "false");
  mHelloRetryPending = memcmp (Body + 2, mHrrRandom, 32) == 0;
  Append (&Out, ",\"legacy_version\":%u", Get16 (Body));
  Size    = Body[Offset++];
  Offset += Size;
  if (Offset + 3 <= Length) {
    Append (&Out, ",\"cipher_suite\":%u", Get16 (Body + Offset));
    Offset += 3;
  }

  if (Offset + 2 <= Length) {
    Size = Get16 (Body + Offset);
    ParseExtensions (Body + Offset + 2, Size <= Length - Offset - 2 ? Size : Length - Offset - 2, 0, &Out);
  }

  Append (&Out, "}");
  Separator (&mServerHellos);
  Append (&mServerHellos, "%s", Out.Data);
  free (Out.Data);
}

static void
MessageCallback (
  int         WriteP,
  int         Version,
  int         ContentType,
  const void  *Buffer,
  size_t      Length,
  SSL         *Ssl,
  void        *Arg
  )
{
  const unsigned char  *Data      = Buffer;
  const char           *Direction = WriteP ? "sent" : "received";

  (void)Version;
  (void)Ssl;
  (void)Arg;

  if ((ContentType == SSL3_RT_HANDSHAKE) && (Length >= 4)) {
    Separator (&mEvents);
    Append (&mEvents, "{\"dir\":\"%s\",\"handshake\":%u", Direction, Data[0]);
    if ((Data[0] == 24) && (Length >= 5)) {
      Append (&mEvents, ",\"request_update\":%u", Data[4]);
    }

    Append (&mEvents, "}");
    if ((Data[0] == 1) && !WriteP) {
      mHelloRetryPending = 0;
      RecordClientHello (Data + 4, Length - 4);
    } else if ((Data[0] == 2) && WriteP) {
      RecordServerHello (Data + 4, Length - 4);
    } else if ((Data[0] == 15) && WriteP && (Length >= 6)) {
      mCertificateVerifyScheme = (int)Get16 (Data + 4);
    }
  } else if ((ContentType == SSL3_RT_ALERT) && (Length >= 2)) {
    Separator (&mEvents);
    Append (&mEvents, "{\"dir\":\"%s\",\"alert_level\":%u,\"alert\":%u}", Direction, Data[0], Data[1]);
  } else if ((ContentType == SSL3_RT_INNER_CONTENT_TYPE) && (Length >= 1) && (Data[0] == SSL3_RT_APPLICATION_DATA)) {
    Separator (&mEvents);
    Append (&mEvents, "{\"dir\":\"%s\",\"application_data\":true}", Direction);
  } else if ((ContentType == SSL3_RT_APPLICATION_DATA) && (Version != TLS1_3_VERSION)) {
    Separator (&mEvents);
    Append (&mEvents, "{\"dir\":\"%s\",\"application_data\":true}", Direction);
  }
}

static int
GenerateCookie (
  SSL            *Ssl,
  unsigned char  *Cookie,
  size_t         *Length
  )
{
  (void)Ssl;
  memset (Cookie, 0xA5, 32);
  *Length = 32;
  return 1;
}

static int
VerifyCookie (
  SSL                  *Ssl,
  const unsigned char  *Cookie,
  size_t               Length
  )
{
  static const unsigned char  Expected[32] = {
    0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
    0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5
  };

  (void)Ssl;
  return (Length == sizeof (Expected)) && (memcmp (Cookie, Expected, Length) == 0);
}

static int
ReadExact (
  int            Socket,
  unsigned char  *Buffer,
  size_t         Length
  )
{
  while (Length != 0) {
    ssize_t  Count = recv (Socket, Buffer, Length, 0);

    if (Count <= 0) {
      return 0;
    }

    Buffer += Count;
    Length -= (size_t)Count;
  }

  return 1;
}

//
// SSL_stateless() fails if its read BIO runs dry mid-ClientHello, so feed it
// whole TLS records (through the next handshake record) from a memory BIO.
//
static int
FeedUntilHandshakeRecord (
  int  Socket,
  BIO  *Memory
  )
{
  unsigned char  Record[5 + 16384 + 256];

  for ( ; ;) {
    size_t  Length;

    if (!ReadExact (Socket, Record, 5)) {
      return 0;
    }

    Length = Get16 (Record + 3);
    if ((Length > sizeof (Record) - 5) || !ReadExact (Socket, Record + 5, Length)) {
      return 0;
    }

    // A middlebox-compatibility change_cipher_spec (RFC 9846 Appendix E.4) is not part of
    // the handshake transcript, and SSL_stateless() resets state before each ClientHello.
    if (Record[0] == SSL3_RT_CHANGE_CIPHER_SPEC) {
      continue;
    }

    BIO_write (Memory, Record, (int)(5 + Length));
    if (Record[0] == SSL3_RT_HANDSHAKE) {
      return 1;
    }
  }
}

static int
WriteAll (
  SSL         *Ssl,
  const void  *Data,
  size_t      Length
  )
{
  size_t  Written = 0;

  return (Length == 0) || ((SSL_write_ex (Ssl, Data, Length, &Written) == 1) && (Written == Length));
}

static const char *
ErrorText (
  void
  )
{
  static char    Text[512];
  unsigned long  Error = ERR_peek_last_error ();

  if (Error == 0) {
    return "";
  }

  ERR_error_string_n (Error, Text, sizeof (Text));
  for (char *Cursor = Text; *Cursor != '\0'; Cursor++) {
    if ((*Cursor == '"') || (*Cursor == '\\')) {
      *Cursor = '\'';
    }
  }

  return Text;
}

static void
Usage (
  void
  )
{
  fprintf (
    stderr,
    "Usage: tls_oracle_server --port N --cert PEM --key PEM --root DIR --json OUT\n"
    "  [--tls12] [--tls13] [--ciphersuites LIST] [--cipher LIST] [--groups LIST]\n"
    "  [--stateless] [--tickets N] [--control none|ticket|keyupdate|close]\n"
    );
  exit (2);
}

int
main (
  int   argc,
  char  **argv
  )
{
  const char          *Port = NULL, *Cert = NULL, *Key = NULL, *Root = NULL, *JsonPath = NULL;
  const char          *Suites = NULL, *Cipher = NULL, *Groups = NULL, *Control = "none";
  int                 MinVersion = TLS1_2_VERSION, MaxVersion = TLS1_3_VERSION, Stateless = 0;
  int                 Tickets = 2, Listener, Client = -1, Reuse = 1, Handshake = 0;
  SSL_CTX             *Context;
  SSL                 *Ssl = NULL;
  struct sockaddr_in  Address = { 0 };
  struct timeval      Timeout = { 20, 0 };
  char                Request[8192] = { 0 }, Path[4096];
  size_t              Used = 0, Count = 0;
  unsigned char       *Response = NULL;
  long                ResponseLength = 0;
  const char          *Closure = "not_observed", *Failure = "", *ControlSent = "";
  char                RequestLine[512] = { 0 };
  FILE                *File;

  for (int Index = 1; Index < argc; Index++) {
    #define VALUE()  ((Index + 1 < argc) ? argv[++Index] : (Usage (), ""))
    if (!strcmp (argv[Index], "--port")) {
      Port = VALUE ();
    } else if (!strcmp (argv[Index], "--cert")) {
      Cert = VALUE ();
    } else if (!strcmp (argv[Index], "--key")) {
      Key = VALUE ();
    } else if (!strcmp (argv[Index], "--root")) {
      Root = VALUE ();
    } else if (!strcmp (argv[Index], "--json")) {
      JsonPath = VALUE ();
    } else if (!strcmp (argv[Index], "--tls12")) {
      MinVersion = MaxVersion = TLS1_2_VERSION;
    } else if (!strcmp (argv[Index], "--tls13")) {
      MinVersion = MaxVersion = TLS1_3_VERSION;
    } else if (!strcmp (argv[Index], "--ciphersuites")) {
      Suites = VALUE ();
    } else if (!strcmp (argv[Index], "--cipher")) {
      Cipher = VALUE ();
    } else if (!strcmp (argv[Index], "--groups")) {
      Groups = VALUE ();
    } else if (!strcmp (argv[Index], "--stateless")) {
      Stateless = 1;
    } else if (!strcmp (argv[Index], "--tickets")) {
      Tickets = atoi (VALUE ());
    } else if (!strcmp (argv[Index], "--control")) {
      Control = VALUE ();
    } else {
      Usage ();
    }
  }

  if (!Port || !Cert || !Key || !Root || !JsonPath) {
    Usage ();
  }

  signal (SIGPIPE, SIG_IGN);
  setvbuf (stdout, NULL, _IONBF, 0);
  Context = SSL_CTX_new (TLS_server_method ());
  if (!Context ||
      !SSL_CTX_set_min_proto_version (Context, MinVersion) ||
      !SSL_CTX_set_max_proto_version (Context, MaxVersion) ||
      (Suites && !SSL_CTX_set_ciphersuites (Context, Suites)) ||
      (Cipher && !SSL_CTX_set_cipher_list (Context, Cipher)) ||
      (Groups && !SSL_CTX_set1_groups_list (Context, Groups)) ||
      !SSL_CTX_set_num_tickets (Context, (size_t)Tickets) ||
      (SSL_CTX_use_certificate_chain_file (Context, Cert) != 1) ||
      (SSL_CTX_use_PrivateKey_file (Context, Key, SSL_FILETYPE_PEM) != 1))
  {
    fprintf (stderr, "SERVER_CONFIG_FAILED %s\n", ErrorText ());
    return 1;
  }

  SSL_CTX_set_msg_callback (Context, MessageCallback);
  SSL_CTX_set_stateless_cookie_generate_cb (Context, GenerateCookie);
  SSL_CTX_set_stateless_cookie_verify_cb (Context, VerifyCookie);

  Listener = socket (AF_INET, SOCK_STREAM, 0);
  setsockopt (Listener, SOL_SOCKET, SO_REUSEADDR, &Reuse, sizeof (Reuse));
  Address.sin_family      = AF_INET;
  Address.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
  Address.sin_port        = htons ((unsigned short)atoi (Port));
  if ((Listener < 0) || bind (Listener, (struct sockaddr *)&Address, sizeof (Address)) || listen (Listener, 1)) {
    perror ("listen");
    return 1;
  }

  // The harness waits for this line instead of probing with a connection.
  puts ("SERVER_READY");

  // Exactly one client connection is evaluated; its outcome is the result.
  Client = accept (Listener, NULL, NULL);
  if (Client < 0) {
    perror ("accept");
    return 1;
  }

  setsockopt (Client, SOL_SOCKET, SO_RCVTIMEO, &Timeout, sizeof (Timeout));
  setsockopt (Client, SOL_SOCKET, SO_SNDTIMEO, &Timeout, sizeof (Timeout));
  Ssl = SSL_new (Context);
  if (Stateless) {
    BIO  *Memory = BIO_new (BIO_s_mem ());
    int  Result  = 0;

    SSL_set_bio (Ssl, Memory, BIO_new_socket (Client, BIO_NOCLOSE));
    for ( ; ;) {
      if (!FeedUntilHandshakeRecord (Client, Memory)) {
        Failure = "stateless_read";
        goto Report;
      }

      Result = SSL_stateless (Ssl);
      if (Result == 1) {
        break;
      }

      // After sending the HelloRetryRequest the next ClientHello is not yet buffered;
      // OpenSSL reports this as an error, so key off the observed HRR instead.
      if ((Result == 0) || mHelloRetryPending) {
        continue;
      }

      Failure = "stateless";
      goto Report;
    }

    SSL_set0_rbio (Ssl, BIO_new_socket (Client, BIO_NOCLOSE));
  } else {
    SSL_set_fd (Ssl, Client);
  }

  if (SSL_accept (Ssl) != 1) {
    Failure = "handshake";
    goto Report;
  }

  Handshake = 1;
  while (strstr (Request, "\r\n\r\n") == NULL) {
    if ((Used == sizeof (Request) - 1) || (SSL_read_ex (Ssl, Request + Used, sizeof (Request) - 1 - Used, &Count) != 1)) {
      Failure = "request";
      goto Report;
    }

    Used         += Count;
    Request[Used] = '\0';
  }

  sscanf (Request, "%511[^\r\n]", RequestLine);
  {
    char  Target[1024] = { 0 };

    if ((sscanf (Request, "GET /%1023s HTTP/1.1", Target) != 1) || strstr (Target, "..") || strchr (Target, '/')) {
      Failure = "request_target";
      goto Report;
    }

    snprintf (Path, sizeof (Path), "%s/%s", Root, Target);
  }

  File = fopen (Path, "rb");
  if (File == NULL) {
    Failure = "fixture";
    goto Report;
  }

  fseek (File, 0, SEEK_END);
  ResponseLength = ftell (File);
  fseek (File, 0, SEEK_SET);
  Response = malloc ((size_t)ResponseLength + 1);
  if ((Response == NULL) || (fread (Response, 1, (size_t)ResponseLength, File) != (size_t)ResponseLength)) {
    fclose (File);
    Failure = "fixture";
    goto Report;
  }

  fclose (File);

  {
    unsigned char  *Body = (unsigned char *)strstr ((char *)Response, "\r\n\r\n");
    size_t         Split = (size_t)ResponseLength;

    if ((Body != NULL) && strcmp (Control, "none")) {
      Split = (size_t)(Body + 4 - Response) + CONTROL_OFFSET;
      if (Split > (size_t)ResponseLength) {
        Split = (size_t)ResponseLength;
      }
    }

    if (!WriteAll (Ssl, Response, Split)) {
      Failure = "write";
      goto Report;
    }

    if (strcmp (Control, "none")) {
      usleep (300000);
      if (!strcmp (Control, "keyupdate")) {
        if ((SSL_key_update (Ssl, SSL_KEY_UPDATE_REQUESTED) != 1) || (SSL_do_handshake (Ssl) != 1)) {
          Failure = "keyupdate";
          goto Report;
        }

        ControlSent = "key_update_requested";
      } else if (!strcmp (Control, "ticket")) {
        if ((SSL_new_session_ticket (Ssl) != 1) || (SSL_do_handshake (Ssl) != 1)) {
          Failure = "ticket";
          goto Report;
        }

        ControlSent = "new_session_ticket";
      } else if (!strcmp (Control, "close")) {
        SSL_shutdown (Ssl);
        ControlSent = "close_notify_mid_body";
        goto Drain;
      } else {
        Failure = "control";
        goto Report;
      }

      usleep (300000);
      if (!WriteAll (Ssl, Response + Split, (size_t)ResponseLength - Split)) {
        Failure = "write";
        goto Report;
      }
    }
  }

  // Connection: close — the server closes its write side first (RFC 9846 section 6.1).
  SSL_shutdown (Ssl);

Drain:
  // Observe how the client closes: close_notify alert, TCP FIN without it, or reset.
  for ( ; ;) {
    char  Discard[4096];
    int   Result = SSL_read (Ssl, Discard, sizeof (Discard));

    if (Result > 0) {
      continue;
    }

    switch (SSL_get_error (Ssl, Result)) {
      case SSL_ERROR_ZERO_RETURN:
        Closure = "close_notify";
        break;
      case SSL_ERROR_SYSCALL:
        Closure = (errno == ECONNRESET) ? "tcp_reset_without_close_notify" : "eof_without_close_notify";
        break;
      case SSL_ERROR_SSL:
        Closure = strstr (ErrorText (), "unexpected eof") ? "eof_without_close_notify" : "tls_error";
        break;
      default:
        Closure = "timeout_or_other";
        break;
    }

    break;
  }

Report:
  {
    FILE  *Json = fopen (JsonPath, "w");

    if (Json == NULL) {
      perror ("json");
      return 1;
    }

    fprintf (
      Json,
      "{\"handshake_complete\":%s,\"failure\":\"%s\",\"error\":\"%s\",\"request_line\":\"%s\","
      "\"control\":\"%s\",\"control_sent\":\"%s\",\"client_closure\":\"%s\",\"certificate_verify_scheme\":%d,"
      "\"client_hellos\":[%s],\"server_hellos\":[%s],\"events\":[%s]}\n",
      Handshake ? "true" : "false",
      Failure,
      ErrorText (),
      RequestLine,
      Control,
      ControlSent,
      Closure,
      mCertificateVerifyScheme,
      mClientHellos.Data ? mClientHellos.Data : "",
      mServerHellos.Data ? mServerHellos.Data : "",
      mEvents.Data ? mEvents.Data : ""
      );
    fclose (Json);
  }

  puts (Failure[0] ? "SERVER_DONE failure" : "SERVER_DONE ok");
  SSL_free (Ssl);
  close (Client);
  close (Listener);
  SSL_CTX_free (Context);
  free (Response);
  return 0;
}
