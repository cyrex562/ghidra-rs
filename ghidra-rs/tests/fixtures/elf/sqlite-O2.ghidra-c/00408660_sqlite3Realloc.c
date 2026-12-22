
long sqlite3Realloc(long param_1,ulong param_2)

{
  int iVar1;
  int iVar2;
  long lVar3;
  int iVar4;
  
  if (param_1 == 0) {
    lVar3 = sqlite3Malloc(param_2);
    return lVar3;
  }
  if (param_2 == 0) {
    sqlite3_free();
  }
  else if (param_2 < 0x7fffff00) {
    iVar1 = (*DAT_004d9198)();
    iVar2 = (*DAT_004d91a0)(param_2 & 0xffffffff);
    if (iVar2 == iVar1) {
      return param_1;
    }
    if (sqlite3Config == 0) {
                    /* WARNING: Could not recover jumptable at 0x00408759. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      lVar3 = (*DAT_004d9190)(param_1,iVar2);
      return lVar3;
    }
    if ((long)DAT_004db918 < (long)param_2) {
      DAT_004db918 = param_2;
    }
    iVar4 = iVar2 - iVar1;
    if (((((iVar4 < 1) || (sqlite3Stat < mem0._8_8_ - (long)iVar4)) || ((long)mem0._16_8_ < 1)) ||
        (sqlite3Stat < mem0._16_8_ - (long)iVar4)) &&
       (lVar3 = (*DAT_004d9190)(param_1,iVar2), lVar3 != 0)) {
      iVar2 = (*DAT_004d9198)(lVar3);
      sqlite3Stat = (iVar2 - iVar1) + sqlite3Stat;
      if (DAT_004db8f0 < sqlite3Stat) {
        DAT_004db8f0 = sqlite3Stat;
        return lVar3;
      }
      return lVar3;
    }
  }
  return 0;
}

