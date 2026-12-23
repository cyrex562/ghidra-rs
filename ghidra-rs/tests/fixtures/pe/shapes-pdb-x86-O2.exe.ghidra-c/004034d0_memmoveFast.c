
uchar * __cdecl memmoveFast(uchar *param_1,uchar *param_2,uint param_3)

{
  uchar *puVar1;
  undefined4 *puVar2;
  uchar *puVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  uchar uVar11;
  uchar uVar12;
  undefined4 uVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  
  if (param_3 < 0x10) {
    if (param_3 < 4) {
      if (param_3 != 0) {
        uVar11 = param_2[param_3 >> 1];
        uVar12 = param_2[param_3 - 1];
        *param_1 = *param_2;
        param_1[param_3 >> 1] = uVar11;
        param_1[param_3 - 1] = uVar12;
      }
    }
    else {
      uVar16 = param_3 >> 1 & 4;
      iVar17 = (param_3 - 4) - uVar16;
      uVar13 = *(undefined4 *)(param_2 + uVar16);
      uVar14 = *(undefined4 *)(param_2 + iVar17);
      uVar15 = *(undefined4 *)(param_2 + (param_3 - 4));
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + uVar16) = uVar13;
      *(undefined4 *)(param_1 + iVar17) = uVar14;
      *(undefined4 *)(param_1 + (param_3 - 4)) = uVar15;
    }
  }
  else if (param_3 < 0x40) {
    uVar4 = *(undefined8 *)param_2;
    uVar16 = param_3 >> 1 & 0x10;
    iVar17 = (param_3 - 0x10) - uVar16;
    uVar5 = *(undefined8 *)(param_2 + uVar16);
    uVar6 = *(undefined8 *)(param_2 + uVar16 + 8);
    uVar7 = *(undefined8 *)(param_2 + iVar17);
    uVar8 = *(undefined8 *)(param_2 + iVar17 + 8);
    uVar9 = *(undefined8 *)(param_2 + (param_3 - 0x10));
    uVar10 = *(undefined8 *)(param_2 + (param_3 - 8));
    *(undefined8 *)(param_1 + 8) = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)param_1 = uVar4;
    *(undefined8 *)(param_1 + uVar16 + 8) = uVar6;
    *(undefined8 *)(param_1 + uVar16) = uVar5;
    *(undefined8 *)(param_1 + iVar17 + 8) = uVar8;
    *(undefined8 *)(param_1 + iVar17) = uVar7;
    *(undefined8 *)(param_1 + (param_3 - 8)) = uVar10;
    *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar9;
  }
  else if (param_2 < param_1) {
    uVar4 = *(undefined8 *)(param_2 + (param_3 - 0x10));
    uVar5 = *(undefined8 *)(param_2 + (param_3 - 8));
    uVar16 = ((uint)(param_1 + param_3) & 0xfffffff0) - (int)param_1;
    uVar6 = *(undefined8 *)param_2;
    uVar7 = *(undefined8 *)(param_2 + 8);
    uVar18 = uVar16 >> 4;
    if (uVar18 != 0) {
      iVar17 = -0x10;
      do {
        puVar1 = param_2 + iVar17 + uVar16;
        uVar13 = *(undefined4 *)(puVar1 + 4);
        uVar14 = *(undefined4 *)(puVar1 + 8);
        uVar15 = *(undefined4 *)(puVar1 + 0xc);
        puVar2 = (undefined4 *)(((uint)(param_1 + param_3) & 0xfffffff0) + iVar17);
        *puVar2 = *(undefined4 *)puVar1;
        puVar2[1] = uVar13;
        puVar2[2] = uVar14;
        puVar2[3] = uVar15;
        iVar17 = iVar17 + -0x10;
        uVar18 = uVar18 - 1;
      } while (uVar18 != 0);
    }
    *(undefined8 *)(param_1 + 8) = uVar7;
    *(undefined8 *)param_1 = uVar6;
    *(undefined8 *)(param_1 + (param_3 - 8)) = uVar5;
    *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar4;
  }
  else {
    uVar4 = *(undefined8 *)param_2;
    uVar5 = *(undefined8 *)(param_2 + 8);
    iVar17 = 0x10 - ((uint)param_2 & 0xf);
    uVar6 = *(undefined8 *)(param_2 + (param_3 - 0x10));
    uVar7 = *(undefined8 *)(param_2 + (param_3 - 8));
    uVar16 = param_3 - iVar17 >> 4;
    do {
      puVar1 = param_2 + iVar17;
      uVar13 = *(undefined4 *)(puVar1 + 4);
      uVar14 = *(undefined4 *)(puVar1 + 8);
      uVar15 = *(undefined4 *)(puVar1 + 0xc);
      puVar3 = param_1 + iVar17;
      *(undefined4 *)puVar3 = *(undefined4 *)puVar1;
      *(undefined4 *)(puVar3 + 4) = uVar13;
      *(undefined4 *)(puVar3 + 8) = uVar14;
      *(undefined4 *)(puVar3 + 0xc) = uVar15;
      iVar17 = iVar17 + 0x10;
      uVar16 = uVar16 - 1;
    } while (uVar16 != 0);
    *(undefined8 *)(param_1 + (param_3 - 8)) = uVar7;
    *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar6;
    *(undefined8 *)(param_1 + 8) = uVar5;
    *(undefined8 *)param_1 = uVar4;
  }
  return param_1;
}

