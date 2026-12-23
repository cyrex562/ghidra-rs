
void FUN_00402dd0(undefined8 *param_1,undefined8 *param_2,uint param_3)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined8 *puVar3;
  undefined4 uVar4;
  uint uVar5;
  int iVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  
  if (0xf < param_3) {
    if (param_3 < 0x40) {
      iVar6 = param_3 - 0x10;
      uVar5 = param_3 >> 1 & 0x10;
      uVar10 = param_2[1];
      uVar12 = *(undefined8 *)((int)param_2 + uVar5);
      uVar13 = ((undefined8 *)((int)param_2 + uVar5))[1];
      *param_1 = *param_2;
      param_1[1] = uVar10;
      puVar3 = (undefined8 *)((int)param_2 + (iVar6 - uVar5));
      uVar10 = *puVar3;
      uVar11 = puVar3[1];
      *(undefined8 *)((int)param_1 + uVar5) = uVar12;
      ((undefined8 *)((int)param_1 + uVar5))[1] = uVar13;
      puVar3 = (undefined8 *)((int)param_1 + (iVar6 - uVar5));
      uVar12 = *(undefined8 *)((int)param_2 + iVar6);
      uVar13 = ((undefined8 *)((int)param_2 + iVar6))[1];
      *puVar3 = uVar10;
      puVar3[1] = uVar11;
      *(undefined8 *)((int)param_1 + iVar6) = uVar12;
      ((undefined8 *)((int)param_1 + iVar6))[1] = uVar13;
      return;
    }
    iVar6 = 8 - ((uint)param_2 & 7);
    uVar10 = param_2[1];
    puVar3 = (undefined8 *)((int)param_2 + iVar6);
    *param_1 = *param_2;
    param_1[1] = uVar10;
    puVar9 = (undefined8 *)((int)param_1 + iVar6);
    uVar5 = param_3 - iVar6 >> 4;
    do {
      uVar10 = *puVar3;
      uVar11 = puVar3[1];
      puVar3 = puVar3 + 2;
      uVar5 = uVar5 - 1;
      *puVar9 = uVar10;
      puVar9[1] = uVar11;
      puVar9 = puVar9 + 2;
    } while (uVar5 != 0);
    puVar3 = (undefined8 *)((int)param_2 + (param_3 - 0x10));
    uVar10 = puVar3[1];
    puVar9 = (undefined8 *)((int)param_1 + (param_3 - 0x10));
    *puVar9 = *puVar3;
    puVar9[1] = uVar10;
    return;
  }
  if (3 < param_3) {
    iVar6 = param_3 - 4;
    uVar5 = param_3 >> 1 & 4;
    uVar8 = *(undefined4 *)((int)param_2 + iVar6);
    uVar7 = *(undefined4 *)((int)param_2 + uVar5);
    uVar4 = *(undefined4 *)((int)param_2 + (iVar6 - uVar5));
    *(undefined4 *)param_1 = *(undefined4 *)param_2;
    *(undefined4 *)((int)param_1 + uVar5) = uVar7;
    *(undefined4 *)((int)param_1 + (iVar6 - uVar5)) = uVar4;
    *(undefined4 *)((int)param_1 + iVar6) = uVar8;
    return;
  }
  if (param_3 != 0) {
    uVar1 = *(undefined1 *)((int)param_2 + (param_3 >> 1));
    uVar2 = *(undefined1 *)((int)param_2 + (param_3 - 1));
    *(undefined1 *)param_1 = *(undefined1 *)param_2;
    *(undefined1 *)((int)param_1 + (param_3 >> 1)) = uVar1;
    *(undefined1 *)((int)param_1 + (param_3 - 1)) = uVar2;
  }
  return;
}

