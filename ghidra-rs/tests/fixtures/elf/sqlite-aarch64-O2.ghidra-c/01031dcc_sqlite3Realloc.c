
long sqlite3Realloc(long param_1,ulong param_2)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  
  if (param_1 == 0) {
    lVar4 = sqlite3Malloc(param_2);
    return lVar4;
  }
  if (param_2 == 0) {
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)();
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_1);
    return 0;
  }
  if (param_2 < 0x7fffff00) {
    iVar2 = (*DAT_01118580)();
    iVar3 = (*DAT_01118588)(param_2 & 0xffffffff);
    uVar1 = iVar3 - iVar2;
    if (uVar1 == 0) goto LAB_01031e9c;
    if (sqlite3Config == 0) {
                    /* WARNING: Could not recover jumptable at 0x01031f60. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      lVar4 = (*DAT_01118578)(param_1,iVar3);
      return lVar4;
    }
    if ((long)DAT_0111a570 < (long)param_2) {
      DAT_0111a570 = param_2;
    }
    if (((((int)uVar1 < 1) || (sqlite3Stat < (long)(DAT_0111a780 - (ulong)uVar1))) ||
        (DAT_0111a788 < 1)) || (sqlite3Stat < (long)(DAT_0111a788 - (ulong)uVar1))) {
      param_1 = (*DAT_01118578)(param_1);
      if (param_1 == 0) {
        return 0;
      }
      iVar3 = (*DAT_01118580)();
      sqlite3Stat = sqlite3Stat + (iVar3 - iVar2);
      if (DAT_0111a548 < sqlite3Stat) {
        DAT_0111a548 = sqlite3Stat;
      }
      goto LAB_01031e9c;
    }
  }
  param_1 = 0;
LAB_01031e9c:
  return param_1;
}

