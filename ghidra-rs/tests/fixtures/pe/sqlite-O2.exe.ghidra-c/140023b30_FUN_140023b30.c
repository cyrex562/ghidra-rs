
undefined8 FUN_140023b30(longlong param_1,longlong param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  bool bVar3;
  int iVar4;
  longlong lVar5;
  undefined8 *puVar6;
  
  if (*(longlong *)(param_1 + 0x18) <= param_2) {
    return 0;
  }
  if (param_2 == 0) {
    puVar6 = *(undefined8 **)(param_1 + 0x10);
    while (puVar6 != (undefined8 *)0x0) {
      puVar2 = (undefined8 *)*puVar6;
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar6);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar6);
      puVar6 = puVar2;
    }
    *(undefined8 *)(param_1 + 0x10) = 0;
  }
  else {
    puVar6 = (undefined8 *)(param_1 + 0x10);
    lVar5 = (longlong)*(int *)(param_1 + 8);
    do {
      puVar6 = (undefined8 *)*puVar6;
      if (puVar6 == (undefined8 *)0x0) break;
      bVar3 = lVar5 <= param_2;
      lVar5 = lVar5 + *(int *)(param_1 + 8);
    } while (bVar3);
    if (puVar6 != (undefined8 *)0x0) {
      puVar2 = (undefined8 *)*puVar6;
      while (puVar2 != (undefined8 *)0x0) {
        puVar1 = (undefined8 *)*puVar2;
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(puVar2);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar2);
        puVar2 = puVar1;
      }
      *puVar6 = 0;
      goto LAB_140023bed;
    }
  }
  puVar6 = (undefined8 *)0x0;
LAB_140023bed:
  *(undefined8 **)(param_1 + 0x20) = puVar6;
  *(longlong *)(param_1 + 0x18) = param_2;
  *(undefined8 *)(param_1 + 0x28) = 0;
  *(undefined8 *)(param_1 + 0x30) = 0;
  return 0;
}

