
long pcache1Alloc(int param_1)

{
  bool bVar1;
  undefined8 uVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  
  if (((int)pcache1_g._92_4_ < param_1) || (pcache1_g._128_8_ == 0)) {
    lVar5 = (long)param_1;
    lVar4 = sqlite3Malloc(lVar5);
    uVar2 = pcache1_g._128_8_;
    if (lVar4 != 0) {
      iVar3 = (*DAT_01118580)();
      if (DAT_0111a580 < lVar5) {
        DAT_0111a580 = lVar5;
      }
      DAT_0111a508 = DAT_0111a508 + iVar3;
      if (DAT_0111a558 < DAT_0111a508) {
        DAT_0111a558 = DAT_0111a508;
      }
      uVar2 = pcache1_g._128_8_;
    }
  }
  else {
    iVar3 = pcache1_g._136_4_ + -1;
    pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ <= (int)pcache1_g._100_4_);
    if (DAT_0111a580 < param_1) {
      DAT_0111a580 = (long)param_1;
    }
    lVar5 = DAT_0111a500 + 1;
    bVar1 = DAT_0111a550 <= DAT_0111a500;
    lVar4 = pcache1_g._128_8_;
    DAT_0111a500 = lVar5;
    uVar2 = *(undefined8 *)pcache1_g._128_8_;
    pcache1_g._136_4_ = iVar3;
    if (bVar1) {
      DAT_0111a550 = lVar5;
    }
  }
  pcache1_g._128_8_ = uVar2;
  return lVar4;
}

