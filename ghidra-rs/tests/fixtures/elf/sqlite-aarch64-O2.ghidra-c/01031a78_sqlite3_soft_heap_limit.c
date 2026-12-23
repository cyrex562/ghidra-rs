
void sqlite3_soft_heap_limit(uint param_1)

{
  ulong uVar1;
  int iVar2;
  ulong uVar3;
  
  iVar2 = sqlite3_initialize();
  if (iVar2 == 0) {
    uVar3 = (ulong)(param_1 & ((int)param_1 >> 0x1f ^ 0xffffffffU));
    uVar1 = uVar3;
    if ((long)DAT_0111a788 <= (long)uVar3) {
      uVar1 = DAT_0111a788;
    }
    DAT_0111a780 = DAT_0111a788;
    if (0 < (int)param_1) {
      DAT_0111a780 = uVar1;
    }
    if ((long)DAT_0111a788 < 1) {
      DAT_0111a780 = uVar3;
    }
    DAT_0111a790 = (uint)(0 < (long)DAT_0111a780 && (long)DAT_0111a780 <= sqlite3Stat);
  }
  return;
}

