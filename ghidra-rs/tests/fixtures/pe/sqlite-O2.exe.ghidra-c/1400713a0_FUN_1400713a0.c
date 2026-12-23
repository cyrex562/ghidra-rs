
void FUN_1400713a0(longlong *param_1,undefined8 *param_2,undefined8 param_3,longlong *param_4)

{
  short sVar1;
  ushort uVar2;
  longlong lVar3;
  longlong *plVar4;
  longlong lVar5;
  longlong lVar6;
  int *piVar7;
  undefined8 *puVar8;
  byte bVar9;
  uint uVar10;
  longlong *plVar11;
  byte *pbVar12;
  byte *pbVar13;
  undefined8 uVar14;
  int iVar15;
  undefined4 uVar16;
  ulonglong uVar17;
  char *pcVar18;
  int iVar19;
  longlong *local_68;
  longlong local_60;
  undefined8 *local_58;
  longlong *local_50;
  longlong *local_48;
  
  if ((int)param_1[6] != 0) {
    return;
  }
  lVar3 = *param_1;
  if (*(char *)(lVar3 + 99) != '\0') {
    return;
  }
  plVar4 = (longlong *)param_1[0x27];
  if (plVar4[0xc] == 0) {
    iVar15 = -0x8000;
  }
  else {
    param_4 = (longlong *)(*(longlong *)(lVar3 + 0x20) + 0x18);
    iVar15 = -1;
    do {
      iVar15 = iVar15 + 1;
      lVar5 = *param_4;
      param_4 = param_4 + 4;
    } while (lVar5 != plVar4[0xc]);
  }
  pcVar18 = *(char **)(*(longlong *)(lVar3 + 0x20) + (longlong)iVar15 * 0x20);
  lVar6 = *plVar4;
  lVar5 = plVar4[1];
  sVar1 = *(short *)((longlong)plVar4 + 0x36);
  uVar2 = *(ushort *)(lVar5 + -8 + (longlong)sVar1 * 0x18);
  if ((((uVar2 == 0) || (*(char *)((longlong)plVar4 + 0x3f) != '\0')) ||
      (piVar7 = (int *)plVar4[10], piVar7 == (int *)0x0)) || (*piVar7 < (int)(uint)uVar2)) {
    pbVar12 = (byte *)0x0;
  }
  else {
    pbVar12 = *(byte **)(piVar7 + (ulonglong)uVar2 * 8 + -6);
  }
  local_58 = param_2;
  local_50 = (longlong *)pcVar18;
  local_48 = param_1;
  plVar11 = (longlong *)FUN_14001a970(lVar3,(byte *)(lVar6 + 0x10),(longlong)pcVar18);
  if (((*(code **)(lVar3 + 0x1f8) != (code *)0x0) && (*(char *)(lVar3 + 0xc5) == '\0')) &&
     (*(char *)((longlong)local_48 + 0x10c) == '\0')) {
    param_4 = (longlong *)*plVar11;
    pcVar18 = (char *)local_50;
    uVar10 = (**(code **)(lVar3 + 0x1f8))
                       (*(undefined8 *)(lVar3 + 0x200),0x1a,local_50,param_4,0,local_48[0x2a]);
    plVar11 = local_48;
    if (uVar10 == 1) {
      uVar16 = 0x17;
LAB_14007156a:
      FUN_1400117e0(local_48);
      *(undefined4 *)(plVar11 + 3) = uVar16;
      return;
    }
    if ((uVar10 & 0xfffffffd) != 0) {
      uVar16 = 1;
      goto LAB_14007156a;
    }
    if (uVar10 != 0) {
      return;
    }
  }
  lVar5 = lVar5 + (longlong)sVar1 * 0x18;
  uVar2 = *(ushort *)(lVar5 + -6);
  if (((uVar2 & 1) != 0) || (plVar4[2] != 0)) {
    FUN_1400117e0(local_48);
    return;
  }
  if ((uVar2 & 0x60) == 0) {
    if (pbVar12 == (byte *)0x0) {
      pbVar13 = (byte *)0x0;
    }
    else {
      pbVar13 = (byte *)0x0;
      if (**(char **)(pbVar12 + 0x10) != 'x') {
        pbVar13 = pbVar12;
      }
    }
    if ((((*(byte *)(lVar3 + 0x31) & 0x40) == 0) || (plVar4[9] == 0)) || (pbVar13 == (byte *)0x0)) {
      if (((*(byte *)(lVar5 + -0x10) & 0xf) != 0) && (pbVar13 == (byte *)0x0)) {
        pcVar18 = "Cannot add a NOT NULL column with default value NULL";
        goto LAB_1400715b3;
      }
      if (pbVar13 == (byte *)0x0) goto LAB_1400715c0;
    }
    else {
      pcVar18 = "Cannot add a REFERENCES column with non-NULL default value";
      param_4 = local_50;
      FUN_140082750(local_48,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",
                    "Cannot add a REFERENCES column with non-NULL default value",local_50);
    }
    local_68 = (longlong *)0x0;
    uVar14 = FUN_14007b360(lVar3,pbVar13,CONCAT71((int7)((ulonglong)pcVar18 >> 8),1),
                           (int)CONCAT71((int7)((ulonglong)param_4 >> 8),0x41),&local_68);
    plVar11 = local_68;
    if ((int)uVar14 != 0) {
      return;
    }
    if (local_68 == (longlong *)0x0) {
      FUN_140082750(local_48,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",
                    "Cannot add a column with non-constant default",local_50);
    }
    FUN_14000d600(plVar11);
  }
  else {
    if ((uVar2 & 0x40) == 0) goto LAB_1400715c0;
    pcVar18 = "cannot add a STORED column";
LAB_1400715b3:
    FUN_140082750(local_48,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",pcVar18,local_50);
  }
LAB_1400715c0:
  puVar8 = (undefined8 *)*local_58;
  local_60 = lVar5;
  if (puVar8 != (undefined8 *)0x0) {
    uVar17 = (ulonglong)*(uint *)(local_58 + 1);
    pbVar12 = (byte *)FUN_14001cfd0(lVar3,uVar17 + 1);
    if (pbVar12 != (byte *)0x0) {
      FUN_1400d2d90((undefined8 *)pbVar12,puVar8,uVar17);
      pbVar12[uVar17] = 0;
      if (*(int *)(local_58 + 1) - 1U != 0) {
        pbVar13 = pbVar12 + (*(int *)(local_58 + 1) - 1U);
        do {
          if (((ulonglong)*pbVar13 != 0x3b) && (((&DAT_1400fd560)[*pbVar13] & 1) == 0)) break;
          *pbVar13 = 0;
          pbVar13 = pbVar13 + -1;
        } while (pbVar12 < pbVar13);
      }
      FUN_140082750(local_48,
                    "UPDATE \"%w\".sqlite_master SET sql = printf(\'%%.%ds, \',sql) || %Q || substr(sql,1+length(printf(\'%%.%ds\',sql))) WHERE type = \'table\' AND name = %Q"
                    ,local_50,(ulonglong)*(uint *)(plVar4 + 8));
      FUN_140001fc0(lVar3,(undefined8 *)pbVar12);
    }
  }
  plVar11 = (longlong *)local_48[2];
  if (plVar11 == (longlong *)0x0) {
    if ((local_48[0x14] == 0) && ((*(byte *)(*local_48 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)local_48 + 0x23) = 1;
    }
    plVar11 = FUN_1400119b0(local_48);
    if (plVar11 == (longlong *)0x0) {
      return;
    }
  }
  if (*(char *)((longlong)local_48 + 0x1f) == '\0') {
    iVar19 = (int)local_48[7] + 1;
    *(int *)(local_48 + 7) = iVar19;
  }
  else {
    bVar9 = *(char *)((longlong)local_48 + 0x1f) - 1;
    *(byte *)((longlong)local_48 + 0x1f) = bVar9;
    iVar19 = *(int *)((longlong)local_48 + (ulonglong)bVar9 * 4 + 200);
  }
  FUN_140053550((longlong)plVar11,0x61,iVar15,iVar19,2);
  FUN_140011c70(plVar11,iVar15);
  FUN_1400534d0((longlong)plVar11,0x54,iVar19,0xfffffffe);
  FUN_1400534d0((longlong)plVar11,0x31,iVar19,(int)plVar11[0x13] + 2);
  FUN_140053550((longlong)plVar11,0x62,iVar15,2,3);
  if (iVar19 != 0) {
    bVar9 = *(byte *)((longlong)local_48 + 0x1f);
    if ((ulonglong)bVar9 < 8) {
      *(byte *)((longlong)local_48 + 0x1f) = bVar9 + 1;
      *(int *)((longlong)local_48 + (ulonglong)bVar9 * 4 + 200) = iVar19;
    }
  }
  FUN_1400c4910(local_48,iVar15,3);
  if ((plVar4[4] != 0) ||
     (((*(byte *)(local_60 + -0x10) & 0xf) != 0 && ((*(byte *)(local_60 + -6) & 0x60) != 0)))) {
    FUN_140082750(local_48,
                  "SELECT CASE WHEN quick_check GLOB \'CHECK*\' THEN raise(ABORT,\'CHECK constraint failed\') ELSE raise(ABORT,\'NOT NULL constraint failed\') END  FROM pragma_quick_check(\"%w\",\"%w\") WHERE quick_check GLOB \'CHECK*\' OR quick_check GLOB \'NULL*\'"
                  ,(byte *)(lVar6 + 0x10),local_50);
  }
  return;
}

