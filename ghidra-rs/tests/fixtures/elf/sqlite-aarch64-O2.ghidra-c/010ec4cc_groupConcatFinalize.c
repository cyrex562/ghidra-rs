
void groupConcatFinalize(long param_1)

{
  int iVar1;
  long lVar2;
  
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    lVar2 = createAggContext(param_1,0);
  }
  else {
    lVar2 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (lVar2 != 0) {
    sqlite3ResultStrAccum(param_1,lVar2);
    lVar2 = *(long *)(lVar2 + 0x28);
    if (lVar2 != 0) {
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(lVar2);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x010ec56c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_01118570)(lVar2);
      return;
    }
  }
  return;
}

