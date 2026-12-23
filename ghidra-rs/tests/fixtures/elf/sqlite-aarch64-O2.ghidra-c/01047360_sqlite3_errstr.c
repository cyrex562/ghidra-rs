
char * sqlite3_errstr(uint param_1)

{
  if (param_1 == 0x204) {
    return "abort due to ROLLBACK";
  }
  if (param_1 == 0x65) {
    return "no more rows available";
  }
  if (param_1 == 100) {
    return "another row available";
  }
  param_1 = param_1 & 0xff;
  if ((param_1 < 0x1d) && ((1L << ((ulong)param_1 & 0x3f) & 0x1410004U) == 0)) {
    return (&sqlite3ErrStr_aMsg)[param_1];
  }
  return "unknown error";
}

