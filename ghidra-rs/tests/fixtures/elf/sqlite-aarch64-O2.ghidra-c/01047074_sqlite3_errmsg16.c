
wchar16 * sqlite3_errmsg16(long param_1)

{
  uint uVar1;
  char cVar2;
  int iVar3;
  ulong uVar4;
  char *pcVar5;
  long lVar6;
  wchar16 *pwVar7;
  undefined2 uVar8;
  
  if (param_1 == 0) {
LAB_0104721c:
    return L"out of memory";
  }
  cVar2 = *(char *)(param_1 + 0x6d);
  if (((cVar2 != 'm') && (cVar2 != 'v')) && (cVar2 != -0x46)) {
    sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
    return L"bad parameter or other API misuse";
  }
  if (*(char *)(param_1 + 99) != '\0') goto LAB_0104721c;
  lVar6 = *(long *)(param_1 + 0x188);
  if (lVar6 != 0) {
    if ((((*(ushort *)(lVar6 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar6 + 10) == '\x02')) {
      pwVar7 = *(wchar16 **)(lVar6 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar6 + 8) & 1) != 0) goto LAB_01047124;
      pwVar7 = (wchar16 *)valueToText(lVar6,2);
    }
    if (pwVar7 != (wchar16 *)0x0) goto LAB_010471e8;
  }
LAB_01047124:
  uVar1 = *(uint *)(param_1 + 0x50);
  uVar4 = (ulong)uVar1;
  if (uVar1 == 0x204) {
    pcVar5 = "abort due to ROLLBACK";
  }
  else if (uVar1 == 0x65) {
    pcVar5 = "no more rows available";
  }
  else if (uVar1 == 100) {
    pcVar5 = "another row available";
  }
  else if (((uint)(uVar4 & 0xff) < 0x1d) && ((1L << (uVar4 & 0x3f) & 0x1410004U) == 0)) {
    pcVar5 = (&sqlite3ErrStr_aMsg)[uVar4 & 0xff];
  }
  else {
    pcVar5 = "unknown error";
  }
  sqlite3ErrorWithMsg(param_1,uVar4,pcVar5);
  lVar6 = *(long *)(param_1 + 0x188);
  pwVar7 = (wchar16 *)0x0;
  if (lVar6 != 0) {
    if ((((*(ushort *)(lVar6 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar6 + 10) == '\x02')) {
      pwVar7 = *(wchar16 **)(lVar6 + 0x10);
    }
    else if ((*(ushort *)(lVar6 + 8) & 1) == 0) {
      pwVar7 = (wchar16 *)valueToText(lVar6,2);
    }
    else {
      pwVar7 = (wchar16 *)0x0;
    }
  }
LAB_010471e8:
  if ((*(char *)(param_1 + 99) != '\0') && (*(int *)(param_1 + 0xdc) == 0)) {
    *(undefined1 *)(param_1 + 99) = 0;
    *(undefined4 *)(param_1 + 400) = 0;
    iVar3 = *(int *)(param_1 + 0x198) + -1;
    *(int *)(param_1 + 0x198) = iVar3;
    uVar8 = 0;
    if (iVar3 == 0) {
      uVar8 = *(undefined2 *)(param_1 + 0x19e);
    }
    *(undefined2 *)(param_1 + 0x19c) = uVar8;
  }
  return pwVar7;
}

