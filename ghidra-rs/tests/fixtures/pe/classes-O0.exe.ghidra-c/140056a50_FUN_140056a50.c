
void FUN_140056a50(longlong param_1,longlong param_2)

{
  int iVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  int iVar5;
  longlong lVar6;
  longlong lVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  longlong lVar11;
  uint uVar12;
  uint uVar13;
  
  lVar11 = param_2;
  if (*(int *)(param_1 + 0x14) < *(int *)(param_2 + 0x14)) {
    lVar11 = param_1;
    param_1 = param_2;
  }
  puVar3 = FUN_140054940(*(int *)(param_1 + 8));
  iVar5 = *(int *)(param_1 + 0x14);
  *(int *)((longlong)puVar3 + 0x14) = iVar5;
  iVar1 = *(int *)(lVar11 + 0x14);
  uVar10 = (longlong)puVar3 + (longlong)iVar1 * 4 + 0x18;
  uVar9 = 0;
  lVar7 = 0;
  do {
    lVar6 = lVar7;
    uVar8 = *(uint *)(param_1 + 0x18 + lVar6);
    uVar12 = *(uint *)(lVar11 + 0x18 + lVar6);
    uVar13 = (uVar12 & 0xffff) + (uVar8 & 0xffff) + uVar9;
    uVar9 = (uVar12 >> 0x10) + (uVar8 >> 0x10) + (uVar13 >> 0x10);
    *(short *)((longlong)puVar3 + lVar6 + 0x1a) = (short)uVar9;
    uVar9 = uVar9 >> 0x10;
    *(short *)((longlong)puVar3 + lVar6 + 0x18) = (short)uVar13;
    lVar7 = lVar6 + 4;
  } while ((ulonglong)((longlong)puVar3 + lVar6 + 0x1c) < uVar10);
  uVar10 = uVar10 + ((longlong)iVar5 - (longlong)iVar1) * 4;
  if ((ulonglong)((longlong)puVar3 + lVar6 + 0x1c) < uVar10) {
    lVar11 = 0;
    do {
      uVar8 = *(uint *)(lVar7 + param_1 + 0x18 + lVar11);
      uVar12 = (uVar8 & 0xffff) + uVar9;
      uVar8 = (uVar8 >> 0x10) + (uVar12 >> 0x10);
      uVar9 = uVar8 >> 0x10;
      *(short *)((longlong)puVar3 + lVar6 + 0x1e + lVar11) = (short)uVar8;
      *(short *)((longlong)puVar3 + lVar6 + 0x1c + lVar11) = (short)uVar12;
      lVar2 = lVar11 + lVar7;
      lVar11 = lVar11 + 4;
    } while ((ulonglong)((longlong)puVar3 + lVar2 + 0x1c) < uVar10);
  }
  if (uVar9 != 0) {
    puVar4 = puVar3;
    if (iVar5 == *(int *)((longlong)puVar3 + 0xc)) {
      puVar4 = FUN_140054940(*(int *)(puVar3 + 1) + 1);
      FUN_140012c40(puVar4 + 2,puVar3 + 2,(longlong)*(int *)((longlong)puVar3 + 0x14) * 4 + 8);
      FUN_140054ae0(puVar3);
      iVar5 = *(int *)((longlong)puVar4 + 0x14);
    }
    *(int *)((longlong)puVar4 + 0x14) = iVar5 + 1;
    *(undefined4 *)((longlong)puVar4 + (longlong)iVar5 * 4 + 0x18) = 1;
  }
  return;
}

