
longlong FUN_14004dff0(longlong param_1,ulonglong param_2,byte *param_3,int param_4)

{
  uint *puVar1;
  ulonglong uVar2;
  uint uVar3;
  int iVar4;
  undefined1 (*pauVar5) [16];
  undefined8 *puVar6;
  uint *puVar7;
  uint *puVar8;
  byte *pbVar9;
  byte bVar10;
  longlong lVar11;
  
  if (param_3 == (byte *)0x0) {
    return *(longlong *)(param_1 + 0x10);
  }
  puVar1 = (uint *)(param_1 + 0x268);
  if (*(longlong *)(param_1 + 0x278) == 0) {
    puVar7 = (uint *)(param_1 + 0x26c);
    puVar8 = puVar1;
  }
  else {
    bVar10 = *param_3;
    if (bVar10 == 0) {
      uVar3 = 0;
    }
    else {
      uVar3 = 0;
      pbVar9 = param_3;
      do {
        pbVar9 = pbVar9 + 1;
        uVar3 = ((byte)(&DAT_1400fd2b0)[bVar10] + uVar3) * -0x61c8864f;
        bVar10 = *pbVar9;
      } while (bVar10 != 0);
    }
    puVar7 = (uint *)(*(longlong *)(param_1 + 0x278) +
                     ((ulonglong)uVar3 % (ulonglong)*puVar1) * 0x10);
    puVar8 = puVar7;
  }
  uVar3 = *puVar7;
  puVar7 = (uint *)&DAT_14011eb38;
  if (uVar3 != 0) {
    puVar8 = puVar8 + 2;
LAB_14004e09f:
    puVar8 = *(uint **)puVar8;
    uVar3 = uVar3 - 1;
    lVar11 = 0;
    do {
      bVar10 = *(byte *)(*(longlong *)(puVar8 + 6) + lVar11);
      if (bVar10 == param_3[lVar11]) {
        if ((ulonglong)bVar10 == 0) {
          puVar7 = puVar8;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar10] != (&DAT_1400fd2b0)[param_3[lVar11]]) goto LAB_14004e0e0;
      lVar11 = lVar11 + 1;
    } while( true );
  }
LAB_14004e0e9:
  pauVar5 = *(undefined1 (**) [16])(puVar7 + 4);
  if ((param_4 == 0) || (pauVar5 != (undefined1 (*) [16])0x0)) {
    if (pauVar5 != (undefined1 (*) [16])0x0) {
LAB_14004e1f5:
      return (longlong)pauVar5 + (param_2 & 0xff) * 0x28 + -0x28;
    }
  }
  else {
    uVar3 = FUN_1400d1d60((longlong)param_3);
    uVar2 = (ulonglong)(uVar3 & 0x3fffffff) + 0x79;
    if (param_1 == 0) {
      pauVar5 = (undefined1 (*) [16])FUN_140002c10(uVar2);
    }
    else {
      pauVar5 = (undefined1 (*) [16])FUN_14001cfd0(param_1,uVar2);
    }
    if (pauVar5 != (undefined1 (*) [16])0x0) {
      FUN_1400d1de0(pauVar5,0,uVar2);
      pbVar9 = pauVar5[7] + 8;
      *(byte **)*pauVar5 = pbVar9;
      (*pauVar5)[8] = 1;
      *(byte **)(pauVar5[2] + 8) = pbVar9;
      pauVar5[3][0] = 2;
      *(byte **)pauVar5[5] = pbVar9;
      pauVar5[5][8] = 3;
      FUN_1400d2d90((undefined8 *)pbVar9,(undefined8 *)param_3,(ulonglong)(uVar3 & 0x3fffffff) + 1);
      puVar6 = (undefined8 *)FUN_14004e370(puVar1,pbVar9,(longlong)pauVar5);
      if (puVar6 == (undefined8 *)0x0) goto LAB_14004e1f5;
      if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
        *(undefined1 *)(param_1 + 99) = 1;
        if (0 < *(int *)(param_1 + 0xe4)) {
          *(undefined4 *)(param_1 + 0x198) = 1;
        }
        *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
        *(undefined2 *)(param_1 + 0x1a4) = 0;
        if (*(longlong *)(param_1 + 0x160) != 0) {
          *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
        }
      }
      if (*(longlong *)(param_1 + 0x300) != 0) {
        FUN_14001cf80(param_1,(ulonglong)puVar6);
        return 0;
      }
      if (puVar6 < *(undefined8 **)(param_1 + 0x1f0)) {
        if (*(undefined8 **)(param_1 + 0x1e0) <= puVar6) {
          *puVar6 = *(undefined8 *)(param_1 + 0x1d8);
          *(undefined8 **)(param_1 + 0x1d8) = puVar6;
          return 0;
        }
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar6) {
          *puVar6 = *(undefined8 *)(param_1 + 0x1c8);
          *(undefined8 **)(param_1 + 0x1c8) = puVar6;
          return 0;
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar6);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar6);
    }
  }
  return 0;
LAB_14004e0e0:
  if (uVar3 == 0) goto LAB_14004e0e9;
  goto LAB_14004e09f;
}

