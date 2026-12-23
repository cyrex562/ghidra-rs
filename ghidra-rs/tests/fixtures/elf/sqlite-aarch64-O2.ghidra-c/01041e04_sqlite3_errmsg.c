
char * sqlite3_errmsg(long param_1)

{
  char cVar1;
  long lVar2;
  char *pcVar3;
  ulong uVar4;
  uint uVar5;
  
  if (param_1 == 0) {
LAB_01041e38:
    return "out of memory";
  }
  cVar1 = *(char *)(param_1 + 0x6d);
  if (((cVar1 != 'm') && (cVar1 != 'v')) && (cVar1 != -0x46)) {
    sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x294b1,&DAT_01004379);
    return "bad parameter or other API misuse";
  }
  if (*(char *)(param_1 + 99) != '\0') goto LAB_01041e38;
  uVar5 = *(uint *)(param_1 + 0x50);
  if (uVar5 == 0) {
    uVar4 = 0;
  }
  else {
    lVar2 = *(long *)(param_1 + 0x188);
    if (lVar2 != 0) {
      if ((((*(ushort *)(lVar2 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x01')) {
        pcVar3 = *(char **)(lVar2 + 0x10);
      }
      else {
        if ((*(ushort *)(lVar2 + 8) & 1) != 0) goto LAB_01041f1c;
        pcVar3 = (char *)valueToText(lVar2,1);
      }
      if (pcVar3 != (char *)0x0) {
        return pcVar3;
      }
      uVar5 = *(uint *)(param_1 + 0x50);
    }
LAB_01041f1c:
    if (uVar5 == 0x204) {
      return "abort due to ROLLBACK";
    }
    if (uVar5 == 0x65) {
      return "no more rows available";
    }
    if (uVar5 == 100) {
      return "another row available";
    }
    uVar4 = (ulong)(uVar5 & 0xff);
    if (0x1c < (uVar5 & 0xff)) goto LAB_01041eec;
  }
  if ((1L << (uVar4 & 0x3f) & 0x1410004U) == 0) {
    return (&sqlite3ErrStr_aMsg)[uVar4];
  }
LAB_01041eec:
  return "unknown error";
}

