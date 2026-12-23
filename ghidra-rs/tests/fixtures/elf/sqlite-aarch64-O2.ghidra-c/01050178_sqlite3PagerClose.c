
void sqlite3PagerClose(long param_1,long param_2)

{
  char cVar1;
  undefined4 uVar2;
  int iVar3;
  uint uVar4;
  undefined8 *puVar5;
  long lVar6;
  code *pcVar7;
  undefined8 *puVar8;
  long *plVar9;
  long lVar10;
  int local_64;
  
  puVar8 = *(undefined8 **)(param_1 + 0x110);
  if (sqlite3Hooks_0 != (code *)0x0) {
    (*sqlite3Hooks_0)();
  }
  lVar6 = *(long *)(param_1 + 0xa8);
  while (lVar6 != 0) {
    lVar10 = *(long *)(lVar6 + 0x20);
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(lVar6);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar6);
    lVar6 = lVar10;
  }
  *(undefined1 *)(param_1 + 8) = 0;
  if ((param_2 == 0) || ((*(byte *)(param_2 + 0x31) >> 3 & 1) != 0)) {
LAB_01050278:
    puVar5 = (undefined8 *)0x0;
  }
  else {
    local_64 = 0;
    if ((*(char *)(param_1 + 0x10) == '\0') && (*(int *)(param_1 + 0x20) != 0)) {
      lVar6 = **(long **)(param_1 + 0x48);
      if (((lVar6 != 0) &&
          (iVar3 = (**(code **)(lVar6 + 0x50))(*(long **)(param_1 + 0x48),0x14,&local_64),
          iVar3 != 0xc)) && (iVar3 != 0 || local_64 != 0)) goto LAB_01050278;
    }
    puVar5 = puVar8;
  }
  sqlite3WalClose(*(undefined8 *)(param_1 + 0x120),param_2,*(undefined1 *)(param_1 + 0xf),
                  *(undefined4 *)(param_1 + 0xc0),puVar5);
  lVar6 = *(long *)(param_1 + 0x70);
  *(undefined8 *)(param_1 + 0x120) = 0;
  *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
  for (; lVar6 != 0; lVar6 = *(long *)(lVar6 + 0x40)) {
    *(undefined4 *)(lVar6 + 0x18) = 1;
  }
  sqlite3PcacheTruncate(*(undefined8 *)(param_1 + 0x118),0);
  if (*(char *)(param_1 + 0x13) != '\0') goto LAB_010502d0;
  plVar9 = *(long **)(param_1 + 0x50);
  lVar6 = *plVar9;
  if (lVar6 != 0) {
    if (*(char *)(param_1 + 0xb) == '\0') {
      uVar4 = (**(code **)(lVar6 + 0x28))(plVar9,2);
      if (uVar4 == 0) {
        plVar9 = *(long **)(param_1 + 0x50);
        lVar6 = *plVar9;
        goto LAB_0105039c;
      }
    }
    else {
LAB_0105039c:
      uVar4 = (**(code **)(lVar6 + 0x30))(plVar9,param_1 + 0x68);
    }
    if (((uVar4 & 0xff) == 0xd) || ((uVar4 & 0xff) == 10)) {
      *(uint *)(param_1 + 0x30) = uVar4;
      *(undefined1 *)(param_1 + 0x15) = 6;
      if (uVar4 == 0) {
        if (*(char *)(param_1 + 0x1b) == '\0') {
          pcVar7 = getPageNormal;
        }
        else {
          pcVar7 = getPageMMap;
        }
      }
      else {
        pcVar7 = getPageError;
      }
      *(code **)(param_1 + 0x108) = pcVar7;
    }
  }
  cVar1 = *(char *)(param_1 + 0x15);
  if (cVar1 != '\0') {
    if (cVar1 == '\x01') {
      if (*(char *)(param_1 + 8) == '\0') {
        pager_end_transaction(param_1,0,0);
      }
    }
    else if (cVar1 != '\x06') {
      if (sqlite3Hooks_0 != (code *)0x0) {
        (*sqlite3Hooks_0)();
      }
      sqlite3PagerRollback(param_1);
      if (sqlite3Hooks_1 != (code *)0x0) {
        (*sqlite3Hooks_1)();
      }
    }
  }
LAB_010502d0:
  pager_unlock(param_1);
  if (sqlite3Hooks_1 != (code *)0x0) {
    (*sqlite3Hooks_1)();
  }
  plVar9 = *(long **)(param_1 + 0x50);
  if (*plVar9 != 0) {
    (**(code **)(*plVar9 + 8))(plVar9);
    *plVar9 = 0;
  }
  plVar9 = *(long **)(param_1 + 0x48);
  if (*plVar9 != 0) {
    (**(code **)(*plVar9 + 8))(plVar9);
    *plVar9 = 0;
  }
  uVar2 = pcache1_g._100_4_;
  if (puVar8 != (undefined8 *)0x0) {
    if ((puVar8 < (ulong)pcache1_g._104_8_) || ((ulong)pcache1_g._112_8_ <= puVar8)) {
      iVar3 = (*DAT_01118580)(puVar8);
      DAT_0111a508 = DAT_0111a508 - iVar3;
      if (sqlite3Config != 0) {
        iVar3 = (*DAT_01118580)(puVar8);
        sqlite3Stat = sqlite3Stat - iVar3;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar8);
    }
    else {
      *puVar8 = pcache1_g._128_8_;
      pcache1_g._128_8_ = puVar8;
      pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
      DAT_0111a500 = DAT_0111a500 + -1;
      pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)uVar2);
    }
  }
  (*DAT_01118648)(*(undefined8 *)(*(long *)(param_1 + 0x118) + 0x40));
  if (sqlite3Config != 0) {
    iVar3 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar3;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(param_1);
  return;
}

