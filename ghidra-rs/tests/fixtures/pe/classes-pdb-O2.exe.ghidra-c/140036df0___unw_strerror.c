
char * __cdecl __unw_strerror(int param_1)

{
  switch(param_1) {
  case -0x1995:
    return "no unwind info found";
  case -0x1994:
    return "unwind info has unsupported version";
  case -0x1993:
    return "unsupported operation or bad value";
  case -0x1992:
    return "bad frame";
  case -0x1991:
    return "invalid IP";
  case -0x1990:
    return "stop unwinding";
  case -0x198f:
    return "attempt to write read-only register";
  case -0x198e:
    return "bad register number";
  case -0x198d:
    return "out of memory";
  case -0x198c:
    return "unspecified (general) error";
  }
  if (param_1 == 0) {
    return "no error";
  }
  return "invalid error code";
}

