
char * FUN_1400194f0(uint param_1)

{
  char *pcVar1;
  
  if (param_1 == 0x204) {
    return "abort due to ROLLBACK";
  }
  if (param_1 == 0x65) {
    return "no more rows available";
  }
  if (param_1 == 100) {
    pcVar1 = "another row available";
  }
  else {
    pcVar1 = "unknown error";
    if (((param_1 & 0xff) < 0x1d) && ((0x1410004UL >> ((ulonglong)(byte)param_1 & 0x3f) & 1) == 0))
    {
      return (&PTR_s_not_an_error_1401084f0)[param_1 & 0xff];
    }
  }
  return pcVar1;
}

