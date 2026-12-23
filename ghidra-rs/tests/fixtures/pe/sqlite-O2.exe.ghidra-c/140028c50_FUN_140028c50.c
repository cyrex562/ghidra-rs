
void FUN_140028c50(longlong param_1)

{
  undefined8 *puVar1;
  int iVar2;
  undefined *puVar3;
  longlong lVar4;
  longlong lVar5;
  bool bVar6;
  
  if (0 < *(int *)(param_1 + 0x80)) {
    lVar5 = 0x10;
    lVar4 = 0;
    do {
      FUN_140027dd0(*(longlong *)(*(longlong *)(param_1 + 0x78) + lVar5));
      lVar4 = lVar4 + 1;
      lVar5 = lVar5 + 0x38;
    } while (lVar4 < *(int *)(param_1 + 0x80));
  }
  puVar1 = *(undefined8 **)(param_1 + 0x58);
  puVar3 = (undefined *)*puVar1;
  if (*(char *)(param_1 + 8) == '\0') {
    if (puVar3 == (undefined *)0x0) goto LAB_140028cba;
  }
  else {
    bVar6 = puVar3 != &DAT_1400fe6d0;
    puVar3 = &DAT_1400fe6d0;
    if (bVar6) goto LAB_140028cba;
  }
  (**(code **)(puVar3 + 8))(puVar1);
  *puVar1 = 0;
LAB_140028cba:
  lVar4 = *(longlong *)(param_1 + 0x78);
  if (lVar4 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(lVar4);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar4);
  }
  *(undefined8 *)(param_1 + 0x78) = 0;
  *(undefined4 *)(param_1 + 0x80) = 0;
  *(undefined4 *)(param_1 + 0x3c) = 0;
  return;
}

