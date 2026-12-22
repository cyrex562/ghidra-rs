
long sqlite3Malloc(long param_1)

{
  int iVar1;
  long lVar2;
  
  if (0x7ffffefe < param_1 - 1U) {
    return 0;
  }
  if (sqlite3Config == 0) {
                    /* WARNING: Could not recover jumptable at 0x00407ffa. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    lVar2 = (*DAT_004d9180)();
    return lVar2;
  }
  iVar1 = (*DAT_004d91a0)();
  if (DAT_004db918 < param_1) {
    DAT_004db918 = param_1;
  }
  if (0 < (long)mem0._8_8_) {
    if (sqlite3Stat < mem0._8_8_ - (long)iVar1) {
      mem0._24_4_ = 0;
    }
    else {
      mem0._24_4_ = 1;
      if ((mem0._16_8_ != 0) && (mem0._16_8_ - (long)iVar1 <= sqlite3Stat)) {
        mem0._24_4_ = 1;
        return 0;
      }
    }
  }
  lVar2 = (*DAT_004d9180)();
  if (lVar2 == 0) {
    return 0;
  }
  iVar1 = (*DAT_004d9198)(lVar2);
  sqlite3Stat = iVar1 + sqlite3Stat;
  if (DAT_004db8f0 < sqlite3Stat) {
    DAT_004db8f0 = sqlite3Stat;
  }
  DAT_004db8e8 = DAT_004db8e8 + 1;
  if (DAT_004db938 < DAT_004db8e8) {
    DAT_004db938 = DAT_004db8e8;
  }
  return lVar2;
}

