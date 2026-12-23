
void FUN_10002ef2(undefined8 *param_1,undefined8 *param_2,uint param_3)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined8 *puVar3;
  undefined4 uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  undefined8 *puVar8;
  int iVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  
  if (param_3 < 0x10) {
    if (param_3 < 4) {
      if (param_3 != 0) {
        uVar1 = *(undefined1 *)((int)param_2 + (param_3 >> 1));
        uVar2 = *(undefined1 *)((int)param_2 + (param_3 - 1));
        *(undefined1 *)param_1 = *(undefined1 *)param_2;
        *(undefined1 *)((int)param_1 + (param_3 >> 1)) = uVar1;
        *(undefined1 *)((int)param_1 + (param_3 - 1)) = uVar2;
      }
    }
    else {
      iVar6 = param_3 - 4;
      uVar5 = param_3 >> 1 & 4;
      uVar10 = *(undefined4 *)((int)param_2 + iVar6);
      uVar11 = *(undefined4 *)((int)param_2 + uVar5);
      uVar4 = *(undefined4 *)((int)param_2 + (iVar6 - uVar5));
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)((int)param_1 + uVar5) = uVar11;
      *(undefined4 *)((int)param_1 + (iVar6 - uVar5)) = uVar4;
      *(undefined4 *)((int)param_1 + iVar6) = uVar10;
    }
  }
  else {
    iVar6 = param_3 - 0x10;
    if (param_3 < 0x40) {
      uVar12 = param_2[1];
      uVar5 = param_3 >> 1 & 0x10;
      uVar13 = *(undefined8 *)((int)param_2 + iVar6);
      uVar14 = ((undefined8 *)((int)param_2 + iVar6))[1];
      uVar15 = *(undefined8 *)((int)param_2 + uVar5);
      uVar16 = ((undefined8 *)((int)param_2 + uVar5))[1];
      puVar3 = (undefined8 *)((int)param_2 + (iVar6 - uVar5));
      uVar17 = *puVar3;
      uVar18 = puVar3[1];
      *param_1 = *param_2;
      param_1[1] = uVar12;
      *(undefined8 *)(uVar5 + (int)param_1) = uVar15;
      ((undefined8 *)(uVar5 + (int)param_1))[1] = uVar16;
      puVar3 = (undefined8 *)((int)param_1 + (iVar6 - uVar5));
      *puVar3 = uVar17;
      puVar3[1] = uVar18;
    }
    else {
      if (param_1 <= param_2) {
        uVar12 = *param_2;
        uVar15 = param_2[1];
        iVar9 = 8 - ((uint)param_2 & 7);
        uVar13 = *(undefined8 *)((int)param_2 + iVar6);
        uVar14 = ((undefined8 *)((int)param_2 + iVar6))[1];
        uVar5 = param_3 - iVar9 >> 4;
        do {
          puVar3 = (undefined8 *)((int)param_2 + iVar9);
          uVar5 = uVar5 - 1;
          uVar16 = puVar3[1];
          puVar8 = (undefined8 *)((int)param_1 + iVar9);
          iVar9 = iVar9 + 0x10;
          *puVar8 = *puVar3;
          puVar8[1] = uVar16;
        } while (uVar5 != 0);
        *(undefined8 *)((int)param_1 + iVar6) = uVar13;
        ((undefined8 *)((int)param_1 + iVar6))[1] = uVar14;
        *param_1 = uVar12;
        param_1[1] = uVar15;
        return;
      }
      uVar12 = *param_2;
      uVar15 = param_2[1];
      uVar7 = param_3 + (int)param_1 & 0xfffffff8;
      uVar13 = *(undefined8 *)((int)param_2 + iVar6);
      uVar14 = ((undefined8 *)((int)param_2 + iVar6))[1];
      uVar5 = uVar7 - (int)param_1 >> 4;
      if (uVar5 != 0) {
        puVar8 = (undefined8 *)(uVar7 - 0x10);
        puVar3 = (undefined8 *)((int)param_2 + ((int)puVar8 - (int)param_1));
        do {
          uVar16 = *puVar3;
          uVar17 = puVar3[1];
          puVar3 = puVar3 + -2;
          uVar5 = uVar5 - 1;
          *puVar8 = uVar16;
          puVar8[1] = uVar17;
          puVar8 = puVar8 + -2;
        } while (uVar5 != 0);
      }
      *param_1 = uVar12;
      param_1[1] = uVar15;
    }
    *(undefined8 *)((int)param_1 + iVar6) = uVar13;
    ((undefined8 *)((int)param_1 + iVar6))[1] = uVar14;
  }
  return;
}

