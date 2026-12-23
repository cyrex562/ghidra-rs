
undefined1 (*) [16]
FUN_1400c0890(longlong *param_1,undefined1 param_2,undefined8 *param_3,longlong param_4,int param_5)

{
  undefined1 (*pauVar1) [16];
  longlong lVar2;
  undefined8 uVar3;
  bool bVar4;
  byte *pbVar5;
  byte bVar6;
  undefined1 (*pauVar7) [16];
  byte *pbVar8;
  undefined8 *puVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  byte bVar13;
  undefined8 *puVar14;
  ulonglong uVar15;
  
  lVar2 = *param_1;
  uVar15 = (ulonglong)*(uint *)(param_3 + 1) + 0x61;
  if (lVar2 == 0) {
    pauVar7 = (undefined1 (*) [16])FUN_140002c10(uVar15);
  }
  else {
    pauVar7 = (undefined1 (*) [16])FUN_14001cfd0(lVar2,uVar15);
  }
  if (pauVar7 == (undefined1 (*) [16])0x0) {
    return (undefined1 (*) [16])0x0;
  }
  FUN_1400d1de0(pauVar7,0,uVar15);
  pauVar1 = pauVar7 + 6;
  FUN_1400d2d90((undefined8 *)pauVar1,(undefined8 *)*param_3,(ulonglong)*(uint *)(param_3 + 1));
  bVar13 = pauVar7[6][0];
  if ((char)(&DAT_1400fd560)[bVar13] < '\0') {
    bVar6 = 0x5d;
    if (bVar13 != 0x5b) {
      bVar6 = bVar13;
    }
    iVar12 = 1;
    uVar15 = 0;
    do {
      bVar13 = *(byte *)((longlong)*pauVar1 + (longlong)iVar12);
      if (bVar13 == bVar6) {
        if (pauVar7[6][(longlong)iVar12 + 1] != bVar6) goto LAB_1400c096d;
        iVar12 = iVar12 + 1;
        bVar13 = bVar6;
      }
      *(byte *)((longlong)*pauVar1 + uVar15) = bVar13;
      uVar15 = uVar15 + 1;
      iVar12 = iVar12 + 1;
    } while( true );
  }
LAB_1400c0975:
  *(undefined1 (**) [16])(pauVar7[1] + 8) = pauVar1;
  (*pauVar7)[0] = param_2;
  uVar10 = (param_5 - (int)param_4) + 1;
  puVar9 = (undefined8 *)(param_4 + -1);
  do {
    puVar14 = puVar9;
    uVar10 = uVar10 - 1;
    puVar9 = (undefined8 *)((longlong)puVar14 + 1);
  } while (((&DAT_1400fd560)[*(byte *)((longlong)puVar14 + 1)] & 1) != 0);
  if (0 < (int)uVar10) {
    do {
      if (((&DAT_1400fd560)[*(byte *)((longlong)puVar14 + (ulonglong)uVar10)] & 1) == 0)
      goto LAB_1400c09c4;
      uVar11 = uVar10 - 1;
      bVar4 = 0 < (int)uVar10;
      uVar10 = uVar11;
    } while (uVar11 != 0 && bVar4);
    uVar10 = 0;
  }
LAB_1400c09c4:
  uVar15 = (ulonglong)(int)uVar10;
  pbVar8 = (byte *)FUN_14001cfd0(lVar2,uVar15 + 1);
  if (pbVar8 != (byte *)0x0) {
    FUN_1400d2d90((undefined8 *)pbVar8,(undefined8 *)((longlong)puVar14 + 1),uVar15);
    pbVar8[uVar15] = 0;
    bVar13 = *pbVar8;
    pbVar5 = pbVar8;
    while (bVar13 != 0) {
      if (((&DAT_1400fd560)[bVar13] & 1) != 0) {
        *pbVar5 = 0x20;
      }
      bVar13 = pbVar5[1];
      pbVar5 = pbVar5 + 1;
    }
  }
  *(byte **)(pauVar7[4] + 8) = pbVar8;
  if ((1 < *(byte *)((longlong)param_1 + 0x10c)) && (*(byte *)((longlong)param_1 + 0x10c) != 3)) {
    uVar3 = *(undefined8 *)(pauVar7[1] + 8);
    if (*param_1 == 0) {
      puVar9 = (undefined8 *)FUN_140002c10(0x20);
    }
    else {
      puVar9 = FUN_14001cfd0(*param_1,0x20);
    }
    if (puVar9 != (undefined8 *)0x0) {
      puVar9[1] = 0;
      puVar9[2] = 0;
      puVar9[3] = 0;
      *puVar9 = uVar3;
      uVar3 = param_3[1];
      puVar9[1] = *param_3;
      puVar9[2] = uVar3;
      puVar9[3] = param_1[0x31];
      param_1[0x31] = (longlong)puVar9;
    }
  }
  return pauVar7;
LAB_1400c096d:
  *(undefined1 *)((longlong)*pauVar1 + (uVar15 & 0xffffffff)) = 0;
  goto LAB_1400c0975;
}

