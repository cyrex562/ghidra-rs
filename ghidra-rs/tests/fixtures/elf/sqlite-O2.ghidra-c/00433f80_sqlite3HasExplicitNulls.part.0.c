
undefined8 sqlite3HasExplicitNulls_part_0(undefined8 param_1,int *param_2)

{
  int iVar1;
  char *pcVar2;
  
  iVar1 = 0;
  if (*param_2 < 1) {
    return 0;
  }
  do {
    if ((*(byte *)((long)param_2 + (long)iVar1 * 0x18 + 0x19) & 0x20) != 0) {
      if (((char)param_2[(long)iVar1 * 6 + 6] == '\0') ||
         (pcVar2 = "LAST", (char)param_2[(long)iVar1 * 6 + 6] == '\x03')) {
        pcVar2 = "FIRST";
      }
      sqlite3ErrorMsg(param_1,"unsupported use of NULLS %s",pcVar2);
      return 1;
    }
    iVar1 = iVar1 + 1;
  } while (*param_2 != iVar1);
  return 0;
}

