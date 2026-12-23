
undefined8 sqlite3BtreeSetPageSize(undefined8 *param_1,uint param_2,uint param_3,int param_4)

{
  undefined8 *puVar1;
  uint uVar2;
  undefined4 uVar3;
  int iVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  
  puVar1 = (undefined8 *)param_1[1];
  puVar1[1] = *param_1;
  *(char *)((long)puVar1 + 0x26) = (char)param_3;
  uVar2 = *(int *)((long)puVar1 + 0x34) - *(int *)(puVar1 + 7);
  if ((int)param_3 <= (int)uVar2) {
    param_3 = uVar2;
  }
  if ((*(byte *)(puVar1 + 5) >> 1 & 1) == 0) {
    if ((param_2 - 0x200 < 0xfe01) && ((param_2 + 0x1ffff & param_2) == 0)) {
      uVar2 = 0x400;
      if ((int)param_3 < 0x21 || param_2 != 0x200) {
        uVar2 = param_2;
      }
      *(uint *)((long)puVar1 + 0x34) = uVar2;
      uVar5 = pcache1_g._104_8_;
      if (puVar1[0x11] != 0) {
        puVar6 = (undefined8 *)(puVar1[0x11] + -4);
        puVar1[0x11] = puVar6;
        uVar3 = pcache1_g._100_4_;
        if ((puVar6 < (ulong)uVar5) || ((ulong)pcache1_g._112_8_ <= puVar6)) {
          iVar4 = (*DAT_01118580)(puVar6);
          DAT_0111a508 = DAT_0111a508 - iVar4;
          if (sqlite3Config != 0) {
            iVar4 = (*DAT_01118580)(puVar6);
            sqlite3Stat = sqlite3Stat - iVar4;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar6);
        }
        else {
          *puVar6 = pcache1_g._128_8_;
          pcache1_g._128_8_ = puVar6;
          pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
          DAT_0111a500 = DAT_0111a500 + -1;
          pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)uVar3);
        }
        puVar1[0x11] = 0;
      }
    }
    uVar5 = sqlite3PagerSetPagesize(*puVar1,(int *)((long)puVar1 + 0x34),param_3);
    *(uint *)(puVar1 + 7) = *(int *)((long)puVar1 + 0x34) - (param_3 & 0xffff);
    if (param_4 != 0) {
      *(ushort *)(puVar1 + 5) = *(ushort *)(puVar1 + 5) | 2;
    }
  }
  else {
    uVar5 = 8;
  }
  return uVar5;
}

