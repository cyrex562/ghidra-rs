
void FUN_1400722e0(longlong *param_1,int *param_2,undefined8 *param_3,undefined8 *param_4)

{
  longlong lVar1;
  longlong lVar2;
  undefined8 *puVar3;
  byte bVar4;
  uint uVar5;
  longlong *plVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  byte *pbVar9;
  byte *pbVar10;
  char *pcVar11;
  ulonglong uVar12;
  int iVar13;
  longlong lVar14;
  byte bVar15;
  char *pcVar16;
  int iVar17;
  undefined4 uVar18;
  
  lVar1 = *param_1;
  if (*(longlong *)(param_2 + 2) == 0) {
    plVar6 = (longlong *)(param_2 + 4);
  }
  else {
    plVar6 = (longlong *)(*(longlong *)(lVar1 + 0x20) + 0x18);
    lVar14 = -0x100000000;
    do {
      lVar14 = lVar14 + 0x100000000;
      lVar2 = *plVar6;
      plVar6 = plVar6 + 4;
    } while (lVar2 != *(longlong *)(param_2 + 2));
    plVar6 = (longlong *)(*(longlong *)(lVar1 + 0x20) + (lVar14 >> 0x1b));
  }
  puVar7 = (undefined8 *)FUN_140011020(param_1,0,*(byte **)(param_2 + 6),*plVar6);
  if ((puVar7 == (undefined8 *)0x0) || (uVar8 = FUN_1400c4710(param_1,puVar7), (int)uVar8 != 0))
  goto LAB_1400723b5;
  pcVar11 = (char *)0x0;
  if (*(char *)((longlong)puVar7 + 0x3f) == '\x02') {
    pcVar11 = "view";
  }
  pcVar16 = "virtual table";
  if (*(char *)((longlong)puVar7 + 0x3f) != '\x01') {
    pcVar16 = pcVar11;
  }
  if (pcVar16 != (char *)0x0) {
    FUN_1400117e0(param_1);
    goto LAB_1400723b5;
  }
  if (puVar7[0xc] == 0) {
    iVar17 = -0x8000;
  }
  else {
    plVar6 = (longlong *)(*(longlong *)(lVar1 + 0x20) + 0x18);
    iVar17 = -1;
    do {
      iVar17 = iVar17 + 1;
      lVar14 = *plVar6;
      plVar6 = plVar6 + 4;
    } while (lVar14 != puVar7[0xc]);
  }
  uVar8 = *(undefined8 *)(*(longlong *)(lVar1 + 0x20) + (longlong)iVar17 * 0x20);
  lVar14 = *param_1;
  if (((*(code **)(lVar14 + 0x1f8) != (code *)0x0) && (*(char *)(lVar14 + 0xc5) == '\0')) &&
     (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
    uVar5 = (**(code **)(lVar14 + 0x1f8))
                      (*(undefined8 *)(lVar14 + 0x200),0x1a,uVar8,*puVar7,0,param_1[0x2a]);
    if (uVar5 == 1) {
      uVar18 = 0x17;
    }
    else {
      if ((uVar5 & 0xfffffffd) == 0) {
        if ((param_3 == (undefined8 *)0x0) || (uVar5 != 0)) goto LAB_1400723b5;
        goto LAB_140072442;
      }
      uVar18 = 1;
    }
    FUN_1400117e0(param_1);
    *(undefined4 *)(param_1 + 3) = uVar18;
LAB_1400723b5:
    FUN_1400504b0(lVar1,param_2);
    return;
  }
  if (param_3 == (undefined8 *)0x0) goto LAB_1400723b5;
LAB_140072442:
  puVar3 = (undefined8 *)*param_3;
  if (puVar3 == (undefined8 *)0x0) goto LAB_1400723b5;
  uVar12 = (ulonglong)*(uint *)(param_3 + 1);
  pbVar9 = (byte *)FUN_14001cfd0(lVar1,uVar12 + 1);
  if (pbVar9 == (byte *)0x0) goto LAB_1400723b5;
  FUN_1400d2d90((undefined8 *)pbVar9,puVar3,uVar12);
  pbVar9[uVar12] = 0;
  bVar15 = *pbVar9;
  if ((char)(&DAT_1400fd560)[bVar15] < '\0') {
    bVar4 = 0x5d;
    if (bVar15 != 0x5b) {
      bVar4 = bVar15;
    }
    iVar13 = 1;
    uVar12 = 0;
    do {
      bVar15 = pbVar9[iVar13];
      if (pbVar9[iVar13] == bVar4) {
        if (pbVar9[(longlong)iVar13 + 1] != bVar4) goto LAB_14007252e;
        iVar13 = iVar13 + 1;
        bVar15 = bVar4;
      }
      pbVar9[uVar12] = bVar15;
      uVar12 = uVar12 + 1;
      iVar13 = iVar13 + 1;
    } while( true );
  }
LAB_140072536:
  uVar5 = (uint)*(short *)((longlong)puVar7 + 0x36);
  if (0 < (int)uVar5) {
    uVar12 = 0;
LAB_140072556:
    lVar14 = 0;
    do {
      bVar15 = *(byte *)(*(longlong *)(puVar7[1] + uVar12 * 0x18) + lVar14);
      if (bVar15 == pbVar9[lVar14]) {
        if ((ulonglong)bVar15 == 0) goto LAB_1400725ab;
      }
      else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[pbVar9[lVar14]]) goto LAB_140072596;
      lVar14 = lVar14 + 1;
    } while( true );
  }
  uVar12 = 0;
LAB_1400725ab:
  if ((uint)uVar12 == uVar5) {
LAB_1400725af:
    FUN_1400117e0(param_1);
    pbVar10 = (byte *)0x0;
  }
  else {
    uVar5 = (uint)(iVar17 == 1);
    FUN_1400c49f0(param_1,uVar8,uVar5,&DAT_1400fd294);
    FUN_1400c4a70(param_1,uVar8,uVar5);
    plVar6 = (longlong *)param_1[0x14];
    if ((longlong *)param_1[0x14] == (longlong *)0x0) {
      plVar6 = param_1;
    }
    *(undefined1 *)((longlong)plVar6 + 0x21) = 1;
    pbVar10 = FUN_140062b90(lVar1,param_4);
    if (pbVar10 != (byte *)0x0) {
      FUN_140082750(param_1,
                    "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_column(sql, type, name, %Q, %Q, %d, %Q, %d, %d) WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\'  AND (type != \'index\' OR tbl_name = %Q)"
                    ,uVar8,uVar8);
      FUN_140082750(param_1,
                    "UPDATE temp.sqlite_master SET sql = sqlite_rename_column(sql, type, name, %Q, %Q, %d, %Q, %d, 1) WHERE type IN (\'trigger\', \'view\')"
                    ,uVar8,*puVar7);
      FUN_1400c4910(param_1,iVar17,1);
      FUN_1400c49f0(param_1,uVar8,uVar5,"after rename");
    }
  }
  FUN_1400504b0(lVar1,param_2);
  if (*(longlong *)(lVar1 + 0x300) == 0) {
    if (pbVar9 < *(byte **)(lVar1 + 0x1f0)) {
      if (pbVar9 < *(byte **)(lVar1 + 0x1e0)) {
        if (pbVar9 < *(byte **)(lVar1 + 0x1e8)) goto LAB_140072750;
        *(undefined8 *)pbVar9 = *(undefined8 *)(lVar1 + 0x1c8);
        *(byte **)(lVar1 + 0x1c8) = pbVar9;
      }
      else {
        *(undefined8 *)pbVar9 = *(undefined8 *)(lVar1 + 0x1d8);
        *(byte **)(lVar1 + 0x1d8) = pbVar9;
      }
    }
    else {
LAB_140072750:
      if (DAT_14011ca28 != 0) {
        iVar17 = (*DAT_14011ca60)(pbVar9);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar17;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pbVar9);
    }
  }
  else {
    FUN_14001cf80(lVar1,(ulonglong)pbVar9);
  }
  if (pbVar10 != (byte *)0x0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)pbVar10);
      return;
    }
    if (*(byte **)(lVar1 + 0x1f0) <= pbVar10) {
LAB_140072803:
      if (DAT_14011ca28 != 0) {
        iVar17 = (*DAT_14011ca60)(pbVar10);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar17;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x000140072839. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_14011ca50)(pbVar10);
      return;
    }
    if (pbVar10 < *(byte **)(lVar1 + 0x1e0)) {
      if (pbVar10 < *(byte **)(lVar1 + 0x1e8)) goto LAB_140072803;
      *(undefined8 *)pbVar10 = *(undefined8 *)(lVar1 + 0x1c8);
      *(byte **)(lVar1 + 0x1c8) = pbVar10;
    }
    else {
      *(undefined8 *)pbVar10 = *(undefined8 *)(lVar1 + 0x1d8);
      *(byte **)(lVar1 + 0x1d8) = pbVar10;
    }
  }
  return;
LAB_14007252e:
  pbVar9[uVar12 & 0xffffffff] = 0;
  goto LAB_140072536;
LAB_140072596:
  uVar12 = uVar12 + 1;
  if (uVar12 == uVar5) goto LAB_1400725af;
  goto LAB_140072556;
}

