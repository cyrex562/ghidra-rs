
void FUN_1400d05f0(longlong *param_1)

{
  longlong lVar1;
  undefined8 *puVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  int iVar7;
  undefined8 *puVar8;
  
  lVar1 = *param_1;
  while ((*(uint *)(lVar1 + 8) < *(uint *)(lVar1 + 0x14) &&
         (puVar2 = *(undefined8 **)(lVar1 + 0x48), *(short *)((longlong)puVar2 + 0x16) == 0))) {
    lVar3 = puVar2[5];
    lVar4 = puVar2[6];
    *(longlong *)(lVar4 + 0x28) = lVar3;
    *(longlong *)(lVar3 + 0x30) = lVar4;
    puVar2[5] = 0;
    lVar3 = puVar2[4];
    *(int *)(lVar3 + 0x34) = *(int *)(lVar3 + 0x34) + -1;
    puVar6 = (undefined8 *)
             (((ulonglong)*(uint *)(puVar2 + 2) % (ulonglong)*(uint *)(lVar3 + 0x3c)) * 8 +
             *(longlong *)(lVar3 + 0x40));
    do {
      puVar8 = puVar6;
      puVar5 = (undefined8 *)*puVar8;
      puVar6 = puVar5 + 3;
    } while (puVar5 != puVar2);
    *puVar8 = *puVar6;
    *(int *)(lVar3 + 0x38) = *(int *)(lVar3 + 0x38) + -1;
    FUN_1400d06d0(puVar2);
  }
  if (((int)param_1[7] == 0) && (lVar1 = param_1[10], lVar1 != 0)) {
    if (DAT_14011ca28 != 0) {
      iVar7 = (*DAT_14011ca60)(lVar1);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar1);
    param_1[9] = 0;
    param_1[10] = 0;
  }
  return;
}

