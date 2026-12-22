
char * sqlite3_errstr(uint param_1)

{
  char *pcVar1;
  
  if (param_1 == 0x65) {
    pcVar1 = "no more rows available";
  }
  else {
    pcVar1 = "abort due to ROLLBACK";
    if ((param_1 != 0x204) && (pcVar1 = "another row available", param_1 != 100)) {
      pcVar1 = "unknown error";
      if ((param_1 & 0xff) < 0x1d) {
        pcVar1 = (&aMsg_69)[param_1 & 0xff];
        if (pcVar1 == (char *)0x0) {
          pcVar1 = "unknown error";
        }
        return pcVar1;
      }
    }
  }
  return pcVar1;
}

