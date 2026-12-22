
wchar16 * sqlite3_errmsg16(long param_1)

{
  int iVar1;
  char cVar2;
  uint uVar3;
  long lVar4;
  wchar16 *pwVar5;
  ulong uVar6;
  char *pcVar7;
  undefined2 uVar8;
  
  if (param_1 == 0) {
    return L"out of memory";
  }
  cVar2 = *(char *)(param_1 + 0x6d);
  if ((cVar2 != -0x46 && cVar2 != 'v') && (cVar2 != 'm')) {
    sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
    return L"bad parameter or other API misuse";
  }
  if (*(char *)(param_1 + 99) != '\0') {
    return L"out of memory";
  }
  lVar4 = *(long *)(param_1 + 0x188);
  if (lVar4 != 0) {
    if (((~*(ushort *)(lVar4 + 8) & 0x202) == 0) && (*(char *)(lVar4 + 10) == '\x02')) {
      if (*(wchar16 **)(lVar4 + 0x10) != (wchar16 *)0x0) {
        return *(wchar16 **)(lVar4 + 0x10);
      }
    }
    else if (((*(ushort *)(lVar4 + 8) & 1) == 0) &&
            (pwVar5 = (wchar16 *)valueToText(lVar4,2), pwVar5 != (wchar16 *)0x0)) goto LAB_0046629d;
  }
  uVar3 = *(uint *)(param_1 + 0x50);
  if (uVar3 == 0x65) {
    pcVar7 = "no more rows available";
  }
  else {
    pcVar7 = "abort due to ROLLBACK";
    if ((uVar3 != 0x204) && (pcVar7 = "another row available", uVar3 != 100)) {
      uVar6 = (ulong)uVar3 & 0xff;
      pcVar7 = "unknown error";
      if (((uint)uVar6 < 0x1d) && (pcVar7 = (&aMsg_69)[uVar6], pcVar7 == (char *)0x0)) {
        pcVar7 = "unknown error";
      }
    }
  }
  sqlite3ErrorWithMsg(param_1,(ulong)uVar3,pcVar7);
  lVar4 = *(long *)(param_1 + 0x188);
  pwVar5 = (wchar16 *)0x0;
  if (lVar4 != 0) {
    if (((~*(ushort *)(lVar4 + 8) & 0x202) == 0) && (*(char *)(lVar4 + 10) == '\x02')) {
      pwVar5 = *(wchar16 **)(lVar4 + 0x10);
    }
    else if ((*(ushort *)(lVar4 + 8) & 1) == 0) {
      pwVar5 = (wchar16 *)valueToText(lVar4,2);
    }
    else {
      pwVar5 = (wchar16 *)0x0;
    }
  }
LAB_0046629d:
  if ((*(char *)(param_1 + 99) != '\0') && (*(int *)(param_1 + 0xdc) == 0)) {
    *(undefined1 *)(param_1 + 99) = 0;
    *(undefined4 *)(param_1 + 400) = 0;
    iVar1 = *(int *)(param_1 + 0x198) + -1;
    uVar8 = 0;
    *(int *)(param_1 + 0x198) = iVar1;
    if (iVar1 == 0) {
      uVar8 = *(undefined2 *)(param_1 + 0x19e);
    }
    *(undefined2 *)(param_1 + 0x19c) = uVar8;
  }
  return pwVar5;
}

