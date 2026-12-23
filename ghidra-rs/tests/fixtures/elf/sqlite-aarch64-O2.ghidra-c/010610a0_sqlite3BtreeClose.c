
void sqlite3BtreeClose(undefined8 *param_1)

{
  undefined8 *puVar1;
  long lVar2;
  int iVar3;
  undefined4 uVar4;
  undefined8 uVar5;
  int iVar6;
  undefined8 *puVar7;
  long lVar8;
  undefined8 *puVar9;
  
  puVar1 = (undefined8 *)param_1[1];
  puVar1[1] = *param_1;
  sqlite3BtreeRollback(param_1,0,0);
  if (*(char *)((long)param_1 + 0x11) != '\0') {
    iVar6 = *(int *)(puVar1 + 0xd);
    iVar3 = iVar6 + -1;
    *(int *)(puVar1 + 0xd) = iVar3;
    if (iVar3 != 0 && 0 < iVar6) goto LAB_0106129c;
    puVar9 = sqlite3SharedCacheList;
    if (sqlite3SharedCacheList == puVar1) {
      sqlite3SharedCacheList = (undefined8 *)puVar1[0xe];
    }
    else {
      do {
        puVar7 = puVar9;
        if (puVar7 == (undefined8 *)0x0) goto LAB_01061134;
        puVar9 = (undefined8 *)puVar7[0xe];
      } while ((undefined8 *)puVar7[0xe] != puVar1);
      puVar7[0xe] = puVar1[0xe];
    }
  }
LAB_01061134:
  sqlite3PagerClose(*puVar1,*param_1);
  if (((code *)puVar1[10] != (code *)0x0) && (puVar1[9] != 0)) {
    (*(code *)puVar1[10])();
  }
  lVar8 = puVar1[9];
  if (lVar8 != 0) {
    if (sqlite3Config != 0) {
      iVar6 = (*DAT_01118580)(lVar8);
      sqlite3Stat = sqlite3Stat - iVar6;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar8);
  }
  uVar5 = pcache1_g._104_8_;
  if (puVar1[0x11] != 0) {
    puVar9 = (undefined8 *)(puVar1[0x11] + -4);
    puVar1[0x11] = puVar9;
    uVar4 = pcache1_g._100_4_;
    if ((puVar9 < (ulong)uVar5) || ((ulong)pcache1_g._112_8_ <= puVar9)) {
      iVar6 = (*DAT_01118580)(puVar9);
      DAT_0111a508 = DAT_0111a508 - iVar6;
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(puVar9);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar9);
    }
    else {
      *puVar9 = pcache1_g._128_8_;
      pcache1_g._128_8_ = puVar9;
      pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
      DAT_0111a500 = DAT_0111a500 + -1;
      pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)uVar4);
    }
    puVar1[0x11] = 0;
  }
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(puVar1);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar1);
LAB_0106129c:
  lVar8 = param_1[4];
  lVar2 = param_1[5];
  if (lVar2 != 0) {
    *(long *)(lVar2 + 0x20) = lVar8;
  }
  if (lVar8 != 0) {
    *(long *)(lVar8 + 0x28) = lVar2;
  }
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010612f8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

