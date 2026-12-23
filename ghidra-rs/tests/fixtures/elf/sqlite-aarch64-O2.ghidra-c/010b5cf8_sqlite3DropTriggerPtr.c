
void sqlite3DropTriggerPtr(long *param_1,undefined8 *param_2)

{
  uint *puVar1;
  int iVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  char *pcVar8;
  byte *pbVar9;
  code *pcVar10;
  undefined4 *puVar11;
  long lVar12;
  undefined1 *puVar13;
  undefined4 uVar14;
  ulong uVar15;
  byte *pbVar16;
  byte *pbVar17;
  int iVar18;
  ulong uVar19;
  long *plVar20;
  undefined8 uVar21;
  long lVar22;
  
  lVar22 = *param_1;
  if (param_2[5] == 0) {
    uVar19 = 0xffff8000;
  }
  else {
    uVar19 = 0xffffffff;
    plVar20 = (long *)(*(long *)(lVar22 + 0x20) + 0x18);
    do {
      lVar12 = *plVar20;
      uVar19 = (ulong)((int)uVar19 + 1);
      plVar20 = plVar20 + 4;
    } while (lVar12 != param_2[5]);
  }
  lVar12 = param_2[6];
  pbVar9 = (byte *)param_2[1];
  puVar1 = (uint *)(lVar12 + 8);
  if (*(long *)(lVar12 + 0x18) == 0) {
    uVar7 = *(uint *)(lVar12 + 0xc);
  }
  else {
    bVar4 = *pbVar9;
    if (bVar4 == 0) {
      uVar7 = 0;
    }
    else {
      uVar7 = 0;
      pbVar16 = pbVar9;
      do {
        pbVar16 = pbVar16 + 1;
        uVar15 = (ulong)bVar4;
        bVar4 = *pbVar16;
        uVar7 = (uVar7 + (byte)sqlite3UpperToLower[uVar15]) * -0x61c8864f;
      } while (bVar4 != 0);
    }
    uVar3 = *puVar1;
    uVar5 = 0;
    if (uVar3 != 0) {
      uVar5 = uVar7 / uVar3;
    }
    puVar1 = (uint *)(*(long *)(lVar12 + 0x18) + (ulong)(uVar7 - uVar5 * uVar3) * 0x10);
    uVar7 = *puVar1;
  }
  if (uVar7 != 0) {
    puVar13 = (undefined1 *)(puVar1 + 2);
LAB_010b5f98:
    puVar13 = *(undefined1 **)puVar13;
    uVar7 = uVar7 - 1;
    pbVar16 = *(byte **)((long)puVar13 + 0x18);
    pbVar17 = pbVar9;
    do {
      bVar4 = *pbVar16;
      if (bVar4 == *pbVar17) {
        if (bVar4 == 0) goto LAB_010b5da4;
      }
      else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar17]) goto LAB_010b5fdc;
      pbVar16 = pbVar16 + 1;
      pbVar17 = pbVar17 + 1;
    } while( true );
  }
  puVar13 = findElementWithHash_nullElement;
LAB_010b5da4:
  iVar18 = (int)uVar19;
  if (*(undefined8 **)((long)puVar13 + 0x10) == (undefined8 *)0x0) goto LAB_010b5e0c;
  pcVar10 = *(code **)(lVar22 + 0x1f0);
  pcVar8 = "sqlite_temp_master";
  if (iVar18 != 1) {
    pcVar8 = "sqlite_master";
  }
  uVar14 = 0xe;
  if (iVar18 != 1) {
    uVar14 = 0x10;
  }
  if (pcVar10 == (code *)0x0) goto LAB_010b5e0c;
  uVar21 = *(undefined8 *)
            (*(long *)(lVar22 + 0x20) + (-(uVar19 >> 0x1f) & 0xffffffe000000000 | uVar19 << 5));
  if ((*(char *)(lVar22 + 0xc5) == '\0') && (*(char *)((long)param_1 + 0x10c) == '\0')) {
    uVar7 = (*pcVar10)(*(undefined8 *)(lVar22 + 0x1f8),uVar14,*param_2,
                       **(undefined8 **)((long)puVar13 + 0x10),uVar21,param_1[0x2a]);
    if (uVar7 == 1) {
LAB_010b6048:
      uVar14 = 0x17;
      pcVar8 = "not authorized";
      goto LAB_010b606c;
    }
    if ((uVar7 & 0xfffffffd) == 0) {
      if (uVar7 != 0) {
        return;
      }
      lVar12 = *param_1;
      pcVar10 = *(code **)(lVar12 + 0x1f0);
      if (pcVar10 == (code *)0x0) goto LAB_010b5e0c;
      goto LAB_010b5dfc;
    }
  }
  else {
    lVar12 = lVar22;
LAB_010b5dfc:
    if ((*(char *)(lVar12 + 0xc5) != '\0') || (*(char *)((long)param_1 + 0x10c) != '\0')) {
LAB_010b5e0c:
      plVar20 = (long *)param_1[2];
      if (plVar20 == (long *)0x0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        plVar20 = (long *)sqlite3VdbeCreate(param_1);
        if (plVar20 == (long *)0x0) {
          return;
        }
      }
      uVar15 = -(uVar19 >> 0x1f) & 0xffffffe000000000 | uVar19 << 5;
      sqlite3NestedParse(param_1,"DELETE FROM %Q.sqlite_master WHERE name=%Q AND type=\'trigger\'",
                         *(undefined8 *)(*(long *)(lVar22 + 0x20) + uVar15),*param_2);
      lVar22 = param_1[2];
      iVar6 = *(int *)(lVar22 + 0x98);
      iVar2 = **(int **)(*(long *)(*param_1 + 0x20) + uVar15 + 0x18);
      if (iVar6 < *(int *)(lVar22 + 0x9c)) {
        puVar11 = (undefined4 *)(*(long *)(lVar22 + 0x90) + (long)iVar6 * 0x18);
        *(int *)(lVar22 + 0x98) = iVar6 + 1;
        *puVar11 = 0x62;
        puVar11[1] = iVar18;
        puVar11[2] = 1;
        puVar11[3] = iVar2 + 1;
        *(undefined8 *)(puVar11 + 4) = 0;
      }
      else {
        growOp3(lVar22,0x62,uVar19,1);
      }
      iVar6 = (int)plVar20[0x13];
      uVar21 = *param_2;
      if (iVar6 < *(int *)((long)plVar20 + 0x9c)) {
        puVar11 = (undefined4 *)(plVar20[0x12] + (long)iVar6 * 0x18);
        *(int *)(plVar20 + 0x13) = iVar6 + 1;
        *puVar11 = 0x97;
        puVar11[1] = iVar18;
        *(undefined8 *)(puVar11 + 2) = 0;
        *(undefined8 *)(puVar11 + 4) = 0;
      }
      else {
        iVar6 = growOp3(plVar20,0x97,uVar19,0,0);
      }
      if (*(char *)(*plVar20 + 99) != '\0') {
        return;
      }
      if (iVar6 < 0) {
        iVar6 = (int)plVar20[0x13] + -1;
      }
      vdbeChangeP4Full(plVar20,plVar20[0x12] + (long)iVar6 * 0x18,uVar21,0);
      return;
    }
    uVar7 = (*pcVar10)(*(undefined8 *)(lVar12 + 0x1f8),9,pcVar8,0,uVar21,param_1[0x2a]);
    if (uVar7 == 1) goto LAB_010b6048;
    if ((uVar7 & 0xfffffffd) == 0) {
      if (uVar7 != 0) {
        return;
      }
      goto LAB_010b5e0c;
    }
  }
  uVar14 = 1;
  pcVar8 = "authorizer malfunction";
LAB_010b606c:
  sqlite3ErrorMsg(param_1,pcVar8);
  *(undefined4 *)(param_1 + 3) = uVar14;
  return;
LAB_010b5fdc:
  if (uVar7 == 0) goto code_r0x010b5fe0;
  goto LAB_010b5f98;
code_r0x010b5fe0:
  puVar13 = findElementWithHash_nullElement;
  goto LAB_010b5da4;
}

