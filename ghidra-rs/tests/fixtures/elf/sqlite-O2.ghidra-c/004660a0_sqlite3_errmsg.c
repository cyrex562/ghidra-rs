
char * sqlite3_errmsg(long param_1)

{
  char cVar1;
  long lVar2;
  char *pcVar3;
  uint uVar4;
  
  if (param_1 == 0) {
    return "out of memory";
  }
  cVar1 = *(char *)(param_1 + 0x6d);
  if ((cVar1 != -0x46 && cVar1 != 'v') && (cVar1 != 'm')) {
    sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x294b1,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return "bad parameter or other API misuse";
  }
  if (*(char *)(param_1 + 99) != '\0') {
    return "out of memory";
  }
  uVar4 = *(uint *)(param_1 + 0x50);
  if (uVar4 == 0) {
    return "not an error";
  }
  lVar2 = *(long *)(param_1 + 0x188);
  if (lVar2 != 0) {
    if (((~*(ushort *)(lVar2 + 8) & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x01')) {
      pcVar3 = *(char **)(lVar2 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar2 + 8) & 1) != 0) goto LAB_00466180;
      pcVar3 = (char *)valueToText(lVar2,1);
    }
    if (pcVar3 != (char *)0x0) {
      return pcVar3;
    }
    uVar4 = *(uint *)(param_1 + 0x50);
  }
LAB_00466180:
  pcVar3 = "no more rows available";
  if ((uVar4 != 0x65) && (pcVar3 = "abort due to ROLLBACK", uVar4 != 0x204)) {
    if (uVar4 == 100) {
      pcVar3 = "another row available";
    }
    else if ((0x1c < (uVar4 & 0xff)) || (pcVar3 = (&aMsg_69)[uVar4 & 0xff], pcVar3 == (char *)0x0))
    {
      pcVar3 = "unknown error";
    }
  }
  return pcVar3;
}

