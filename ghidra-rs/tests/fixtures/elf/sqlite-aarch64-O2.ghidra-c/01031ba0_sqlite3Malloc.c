
long sqlite3Malloc(long param_1)

{
  int iVar1;
  long lVar2;
  
  if (param_1 - 0x7fffff00U < 0xffffffff80000101) {
LAB_01031bc4:
    lVar2 = 0;
  }
  else {
    if (sqlite3Config == 0) {
                    /* WARNING: Could not recover jumptable at 0x01031cbc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      lVar2 = (*DAT_01118568)();
      return lVar2;
    }
    iVar1 = (*DAT_01118588)();
    if (DAT_0111a570 < param_1) {
      DAT_0111a570 = param_1;
    }
    if (0 < DAT_0111a780) {
      if (sqlite3Stat < DAT_0111a780 - iVar1) {
        DAT_0111a790 = 0;
      }
      else {
        DAT_0111a790 = 1;
        if ((DAT_0111a788 != 0) && (DAT_0111a788 - iVar1 <= sqlite3Stat)) goto LAB_01031bc4;
      }
    }
    lVar2 = (*DAT_01118568)();
    if (lVar2 != 0) {
      iVar1 = (*DAT_01118580)();
      sqlite3Stat = sqlite3Stat + iVar1;
      if (DAT_0111a548 < sqlite3Stat) {
        DAT_0111a548 = sqlite3Stat;
      }
      if (DAT_0111a590 <= DAT_0111a540) {
        DAT_0111a590 = DAT_0111a540 + 1;
      }
      DAT_0111a540 = DAT_0111a540 + 1;
    }
  }
  return lVar2;
}

