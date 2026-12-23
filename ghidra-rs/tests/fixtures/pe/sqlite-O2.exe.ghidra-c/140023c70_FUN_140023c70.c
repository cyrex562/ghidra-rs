
uint FUN_140023c70(uint *param_1,int param_2)

{
  undefined1 (*pauVar1) [16];
  byte *pbVar2;
  ulonglong uVar3;
  int iVar4;
  undefined8 *puVar5;
  uint uVar6;
  ulonglong uVar7;
  uint uVar8;
  uint *puVar9;
  longlong lVar10;
  
  if (param_1 == (uint *)0x0) {
    return 0;
  }
  uVar6 = param_2 - 1;
  uVar7 = (ulonglong)uVar6;
  puVar9 = param_1;
  if (0xf80 < *param_1) {
    do {
      uVar8 = puVar9[2];
      if (uVar8 == 0) {
        uVar8 = (int)uVar7 + 1;
        uVar7 = (ulonglong)(uint)((int)uVar7 + (int)(uVar7 / 0x7c) * -0x7c);
        pauVar1 = (undefined1 (*) [16])(puVar9 + 4);
        uVar6 = puVar9[uVar7 + 4];
        if (uVar6 != 0) goto LAB_140023d50;
        uVar6 = puVar9[1];
        if (0x7a < uVar6) goto LAB_140023da1;
        goto LAB_140023d7d;
      }
      uVar3 = uVar7 / uVar8;
      uVar7 = uVar7 % (ulonglong)uVar8;
      uVar6 = (uint)uVar7;
      param_1 = *(uint **)(puVar9 + uVar3 * 2 + 4);
      if (param_1 == (uint *)0x0) {
        param_1 = (uint *)FUN_140002c10(0x200);
        if (param_1 == (uint *)0x0) {
          (puVar9 + uVar3 * 2 + 4)[0] = 0;
          (puVar9 + uVar3 * 2 + 4)[1] = 0;
          return 7;
        }
        FUN_1400d1de0((undefined1 (*) [16])(param_1 + 1),0,0x1fc);
        *param_1 = uVar8;
        *(uint **)(puVar9 + uVar3 * 2 + 4) = param_1;
      }
      puVar9 = param_1;
    } while (0xf80 < *param_1);
  }
  pbVar2 = (byte *)((longlong)param_1 + (ulonglong)(uVar6 >> 3) + 0x10);
  *pbVar2 = *pbVar2 | (byte)(1 << ((byte)uVar6 & 7));
  return 0;
LAB_140023d50:
  do {
    if (uVar6 == uVar8) {
      return 0;
    }
    uVar6 = (int)uVar7 + 1;
    uVar7 = (ulonglong)uVar6;
    if (0x7b < uVar6) {
      uVar7 = 0;
    }
    uVar6 = *(uint *)(*pauVar1 + uVar7 * 4);
  } while (uVar6 != 0);
  uVar6 = puVar9[1];
  if (uVar6 < 0x3e) {
LAB_140023d7d:
    puVar9[1] = uVar6 + 1;
    puVar9[uVar7 + 4] = uVar8;
    uVar6 = 0;
  }
  else {
LAB_140023da1:
    puVar5 = (undefined8 *)FUN_140002c10(0x1f0);
    if (puVar5 == (undefined8 *)0x0) {
      uVar6 = 7;
    }
    else {
      FUN_1400d2d90(puVar5,(undefined8 *)pauVar1,0x1f0);
      lVar10 = 0;
      FUN_1400d1de0(pauVar1,0,0x1f0);
      puVar9[2] = (uint)(((ulonglong)*puVar9 + 0x3d) / 0x3e);
      uVar6 = FUN_140023c70(puVar9,uVar8);
      do {
        iVar4 = *(int *)((longlong)puVar5 + lVar10 * 4);
        if (iVar4 != 0) {
          uVar8 = FUN_140023c70(puVar9,iVar4);
          uVar6 = uVar6 | uVar8;
        }
        lVar10 = lVar10 + 1;
      } while (lVar10 != 0x7c);
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar5);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar5);
    }
  }
  return uVar6;
}

