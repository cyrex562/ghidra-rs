
void pcache1FreePage(undefined8 *param_1)

{
  undefined4 uVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  
  uVar1 = pcache1_g._100_4_;
  lVar4 = param_1[4];
  if (*(short *)((long)param_1 + 0x14) == 0) {
    param_1 = (undefined8 *)*param_1;
    if (param_1 != (undefined8 *)0x0) {
      if ((param_1 < (ulong)pcache1_g._104_8_) || ((ulong)pcache1_g._112_8_ <= param_1)) {
        iVar2 = (*DAT_01118580)(param_1);
        DAT_0111a508 = DAT_0111a508 - iVar2;
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(param_1);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(param_1);
      }
      else {
        *param_1 = pcache1_g._128_8_;
        pcache1_g._128_8_ = param_1;
        pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
        DAT_0111a500 = DAT_0111a500 + -1;
        pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)uVar1);
      }
    }
  }
  else {
    uVar3 = *(undefined8 *)(lVar4 + 0x48);
    *(undefined8 **)(lVar4 + 0x48) = param_1;
    param_1[3] = uVar3;
  }
  **(int **)(lVar4 + 8) = **(int **)(lVar4 + 8) + -1;
  return;
}

