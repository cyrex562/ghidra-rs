
undefined8 sqlite3NotPureFunc(undefined8 *param_1)

{
  ushort uVar1;
  int iVar2;
  long lVar3;
  char *pcVar4;
  undefined8 uVar5;
  
  uVar5 = 1;
  pcVar4 = (char *)(*(long *)(param_1[3] + 0x90) + (long)*(int *)(param_1 + 4) * 0x18);
  if (*pcVar4 == '@') {
    uVar1 = *(ushort *)(pcVar4 + 2);
    pcVar4 = "an index";
    if ((uVar1 & 8) != 0) {
      pcVar4 = "a generated column";
    }
    if ((uVar1 & 4) != 0) {
      pcVar4 = "a CHECK constraint";
    }
    lVar3 = sqlite3_mprintf("non-deterministic use of %s() in %s",*(undefined8 *)(param_1[1] + 0x38)
                            ,pcVar4);
    *(undefined4 *)((long)param_1 + 0x24) = 1;
    sqlite3VdbeMemSetStr(*param_1,lVar3,0xffffffffffffffff,1,0xffffffffffffffff);
    if (lVar3 != 0) {
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(lVar3);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar3);
    }
    uVar5 = 0;
  }
  return uVar5;
}

