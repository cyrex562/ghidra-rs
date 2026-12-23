
void freeTempSpace(long param_1)

{
  undefined4 uVar1;
  undefined8 uVar2;
  int iVar3;
  undefined8 *puVar4;
  
  uVar2 = pcache1_g._104_8_;
  if (*(long *)(param_1 + 0x88) != 0) {
    puVar4 = (undefined8 *)(*(long *)(param_1 + 0x88) + -4);
    *(undefined8 **)(param_1 + 0x88) = puVar4;
    uVar1 = pcache1_g._100_4_;
    if ((puVar4 < (ulong)uVar2) || ((ulong)pcache1_g._112_8_ <= puVar4)) {
      iVar3 = (*DAT_01118580)(puVar4);
      DAT_0111a508 = DAT_0111a508 - iVar3;
      if (sqlite3Config != 0) {
        iVar3 = (*DAT_01118580)(puVar4);
        sqlite3Stat = sqlite3Stat - iVar3;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar4);
    }
    else {
      *puVar4 = pcache1_g._128_8_;
      pcache1_g._128_8_ = puVar4;
      pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
      DAT_0111a500 = DAT_0111a500 + -1;
      pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)uVar1);
    }
    *(undefined8 *)(param_1 + 0x88) = 0;
  }
  return;
}

