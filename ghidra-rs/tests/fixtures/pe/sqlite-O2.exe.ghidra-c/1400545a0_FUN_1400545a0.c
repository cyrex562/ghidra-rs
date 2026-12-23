
uint FUN_1400545a0(longlong *param_1,longlong *param_2,longlong *param_3,longlong *param_4,
                  longlong param_5)

{
  byte bVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong *puVar4;
  int iVar5;
  uint uVar6;
  double dVar7;
  double *pdVar8;
  char *pcVar9;
  undefined8 *puVar10;
  double *pdVar11;
  uint uVar12;
  longlong *plVar13;
  longlong *plVar14;
  ulonglong uVar15;
  longlong local_68;
  double *pdStack_60;
  uint local_58;
  int local_54;
  uint local_50;
  ushort local_4c;
  
  lVar2 = *param_1;
  plVar13 = param_4;
  FUN_140009ec0((longlong *)param_1[1],param_2,(double)param_3,param_4);
  param_1[1] = 0;
  lVar3 = param_1[3];
  if (lVar3 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(lVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar3);
  }
  param_1[3] = 0;
  lVar3 = param_1[4];
  if (lVar3 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(lVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar3);
  }
  param_1[4] = 0;
  if (0 < (int)param_4) {
    bVar1 = *(byte *)(*(longlong *)(lVar2 + 0x20) + 9);
    uVar15 = 0;
    do {
      puVar4 = *(ulonglong **)(param_5 + uVar15 * 8);
      if (puVar4 != (ulonglong *)0x0) {
        if (((~(uint)puVar4[1] & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
          dVar7 = (double)puVar4[2];
        }
        else {
          if (((uint)puVar4[1] & 1) != 0) goto LAB_140054697;
          dVar7 = (double)FUN_140033110(puVar4,1);
        }
        if (dVar7 != 0.0) {
          puVar10 = FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,dVar7,param_3,
                                  (longlong)plVar13);
          param_1[(ulonglong)((bVar1 & 0x20) == 0) + uVar15 + 3] = (longlong)puVar10;
          if (puVar10 == (undefined8 *)0x0) goto LAB_1400547cf;
        }
      }
LAB_140054697:
      uVar15 = uVar15 + 1;
    } while (((ulonglong)param_4 & 0xffffffff) != uVar15);
  }
  local_54 = *(int *)(*(longlong *)(lVar2 + 0x18) + 0x8c);
  local_68 = 0;
  pdStack_60 = (double *)0x0;
  local_58 = 0;
  local_50 = 0;
  local_4c = 0;
  FUN_140005af0(&local_68,(undefined8 *)"PRAGMA ",7);
  if (param_1[4] != 0) {
    FUN_1400058e0();
  }
  puVar10 = (undefined8 *)**(undefined8 **)(lVar2 + 0x20);
  if (puVar10 == (undefined8 *)0x0) {
    uVar12 = 0;
    if (local_50 < local_58) goto LAB_140054789;
  }
  else {
    uVar6 = FUN_1400d1d60((longlong)puVar10);
    uVar12 = uVar6 & 0x3fffffff;
    uVar15 = (ulonglong)local_50;
    if (local_50 + uVar12 < local_58) {
      if (uVar12 != 0) {
        local_50 = local_50 + uVar12;
        FUN_1400d2d90((undefined8 *)(uVar15 + (longlong)pdStack_60),puVar10,
                      (ulonglong)(uVar6 & 0x3fffffff));
      }
      goto LAB_140054789;
    }
  }
  FUN_140005af0(&local_68,puVar10,uVar12);
LAB_140054789:
  if (param_1[3] != 0) {
    FUN_1400058e0();
  }
  pdVar8 = pdStack_60;
  if (((pdStack_60 != (double *)0x0) &&
      (*(undefined1 *)((longlong)pdStack_60 + (ulonglong)local_50) = 0, local_54 != 0)) &&
     ((local_4c & 0x400) == 0)) {
    pdVar8 = (double *)FUN_14001d270(&local_68);
  }
  if (pdVar8 == (double *)0x0) {
LAB_1400547cf:
    uVar12 = 7;
  }
  else {
    plVar13 = (longlong *)0xffffffff;
    plVar14 = (longlong *)0x80;
    pdVar11 = pdVar8;
    uVar12 = FUN_140013f30(*(longlong **)(lVar2 + 0x18),(longlong *)pdVar8,0xffffffff,0x80,0,
                           param_1 + 1,(longlong *)0x0);
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(pdVar8);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pdVar8);
    if (uVar12 == 0) {
      uVar12 = FUN_140054890((longlong)param_1,pdVar11,(double)plVar13,plVar14);
    }
    else {
      pcVar9 = FUN_140013c40(*(longlong *)(lVar2 + 0x18),pdVar11,plVar13,plVar14);
      puVar10 = FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,(double)pcVar9,plVar13,
                              (longlong)plVar14);
      *(undefined8 **)(lVar2 + 0x10) = puVar10;
    }
  }
  return uVar12;
}

