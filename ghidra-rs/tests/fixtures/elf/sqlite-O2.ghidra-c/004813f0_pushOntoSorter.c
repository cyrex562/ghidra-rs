
void pushOntoSorter(long *param_1,undefined8 *param_2,long param_3,int param_4,int param_5,
                   int param_6,int param_7)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  int *piVar4;
  long *plVar5;
  undefined4 *puVar6;
  long lVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  undefined1 *puVar12;
  long lVar13;
  undefined8 uVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  int iVar18;
  int local_68;
  int local_54;
  
  piVar4 = (int *)*param_2;
  plVar5 = (long *)param_1[2];
  iVar15 = *piVar4;
  uVar16 = ~(uint)*(byte *)((long)param_2 + 0x24) & 1;
  iVar8 = iVar15 + uVar16 + param_6;
  iVar1 = *(int *)(param_2 + 1);
  if (param_7 == 0) {
    iVar18 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = (int)param_1[7] + iVar8;
  }
  else {
    iVar18 = param_4 - param_7;
  }
  if (*(int *)(param_3 + 0xc) == 0) {
    local_68 = *(int *)(param_3 + 8);
  }
  else {
    local_68 = *(int *)(param_3 + 0xc) + 1;
  }
  iVar9 = *(int *)((long)param_1 + 0x44) + -1;
  *(int *)((long)param_1 + 0x44) = iVar9;
  *(int *)((long)param_2 + 0x1c) = iVar9;
  sqlite3ExprCodeExprList_isra_0
            (param_1,piVar4,iVar18,param_5,(-(uint)(param_5 == 0) & 0xfffffffc) + 5);
  if (uVar16 != 0) {
    sqlite3VdbeAddOp3(plVar5,0x7c,*(undefined4 *)((long)param_2 + 0xc),iVar18 + iVar15,0);
  }
  if ((param_7 == 0) && (0 < param_6)) {
    sqlite3VdbeAddOp3(param_1[2],0x4d,param_4,iVar18 + iVar15 + uVar16);
    if (0 < iVar1) goto LAB_004815f0;
LAB_004814b7:
    if (local_68 != 0) {
      local_54 = 0;
      iVar9 = (int)plVar5[0x13];
      goto LAB_0048193e;
    }
  }
  else {
    if (iVar1 < 1) goto LAB_004814b7;
LAB_004815f0:
    puVar6 = (undefined4 *)param_2[5];
    iVar9 = *(int *)(param_2 + 1);
    lVar7 = param_1[2];
    local_54 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = local_54;
    if (puVar6 != (undefined4 *)0x0) {
      sqlite3ExprCodeExprList_isra_0
                (param_1,*(undefined8 *)(param_3 + 0x20),*puVar6,0,*(undefined1 *)(puVar6 + 1));
    }
    sqlite3VdbeAddOp3(lVar7,0x5f,iVar18 + iVar9,iVar8 - iVar9,local_54);
    iVar2 = *(int *)(param_2 + 1);
    iVar11 = (int)plVar5[0x13];
    iVar9 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = (int)param_1[7] + iVar2;
    if (uVar16 == 0) {
      iVar10 = *(int *)((long)param_2 + 0xc);
      if (*(int *)((long)plVar5 + 0x9c) <= iVar11) {
        uVar14 = 0x76;
        goto LAB_004819ef;
      }
      *(int *)(plVar5 + 0x13) = iVar11 + 1;
      lVar13 = (long)iVar11;
      lVar7 = plVar5[0x12];
      *(int *)(lVar7 + 4 + lVar13 * 0x18) = iVar10;
      *(undefined8 *)(lVar7 + 8 + lVar13 * 0x18) = 0;
      *(undefined8 *)(lVar7 + 0x10 + lVar13 * 0x18) = 0;
      *(undefined4 *)(lVar7 + lVar13 * 0x18) = 0x76;
LAB_00481732:
      iVar10 = iVar2;
    }
    else {
      iVar10 = iVar18 + iVar15;
      if (iVar11 < *(int *)((long)plVar5 + 0x9c)) {
        *(int *)(plVar5 + 0x13) = iVar11 + 1;
        lVar13 = (long)iVar11;
        lVar7 = plVar5[0x12];
        *(int *)(lVar7 + 4 + lVar13 * 0x18) = iVar10;
        *(undefined8 *)(lVar7 + 8 + lVar13 * 0x18) = 0;
        *(undefined8 *)(lVar7 + 0x10 + lVar13 * 0x18) = 0;
        *(undefined4 *)(lVar7 + lVar13 * 0x18) = 0x14;
        goto LAB_00481732;
      }
      uVar14 = 0x14;
LAB_004819ef:
      iVar11 = growOp3(plVar5,uVar14,iVar10,0,0);
      iVar10 = *(int *)(param_2 + 1);
    }
    sqlite3VdbeAddOp3(plVar5,0x58,iVar9,iVar18,iVar10);
    iVar10 = *(int *)(param_2 + 3);
    if (iVar10 < 0) {
      iVar10 = (int)plVar5[0x13] + -1;
    }
    puVar12 = &dummy_68;
    if (*(char *)(*plVar5 + 99) == '\0') {
      puVar12 = (undefined1 *)(plVar5[0x12] + (long)iVar10 * 0x18);
    }
    if (*(char *)(*param_1 + 99) != '\0') {
      return;
    }
    lVar7 = *(long *)(puVar12 + 0x10);
    *(uint *)(puVar12 + 8) = (iVar15 - iVar2) + uVar16 + param_6;
    memset(*(void **)(lVar7 + 0x18),0,(ulong)*(ushort *)(lVar7 + 6));
    sqlite3VdbeChangeP4(plVar5,0xffffffff,lVar7,0xfffffff7);
    uVar14 = sqlite3KeyInfoFromExprList
                       (param_1,*param_2,iVar1,
                        ((uint)*(ushort *)(lVar7 + 8) - (uint)*(ushort *)(lVar7 + 6)) + -1);
    iVar17 = (int)plVar5[0x13];
    *(undefined8 *)(puVar12 + 0x10) = uVar14;
    sqlite3VdbeAddOp3(plVar5,0x10,iVar17 + 1,0,iVar17 + 1);
    iVar2 = *(int *)((long)param_1 + 0x44) + -1;
    *(int *)((long)param_1 + 0x44) = iVar2;
    iVar10 = (int)param_1[7] + 1;
    *(int *)((long)param_2 + 0x14) = iVar2;
    *(int *)(param_1 + 7) = iVar10;
    *(int *)(param_2 + 2) = iVar10;
    sqlite3VdbeAddOp3(plVar5,0xc,iVar10,iVar2,0);
    sqlite3VdbeAddOp3(plVar5,0x90,*(undefined4 *)((long)param_2 + 0xc),0,0);
    if (local_68 != 0) {
      sqlite3VdbeAddOp3(plVar5,0x14,local_68,*(undefined4 *)((long)param_2 + 0x1c),0);
    }
    if (iVar11 < 0) {
      iVar11 = (int)plVar5[0x13] + -1;
    }
    puVar12 = &dummy_68;
    if (*(char *)(*plVar5 + 99) == '\0') {
      puVar12 = (undefined1 *)(plVar5[0x12] + (long)iVar11 * 0x18);
    }
    lVar7 = param_1[2];
    *(int *)(puVar12 + 8) = (int)plVar5[0x13];
    sqlite3VdbeAddOp3(lVar7,0x4d,iVar18,iVar9,*(undefined4 *)(param_2 + 1));
    iVar9 = (int)plVar5[0x13];
    if (iVar17 < 0) {
      iVar17 = iVar9 + -1;
    }
    puVar12 = &dummy_68;
    if (*(char *)(*plVar5 + 99) == '\0') {
      puVar12 = (undefined1 *)(plVar5[0x12] + (long)iVar17 * 0x18);
    }
    *(int *)(puVar12 + 8) = iVar9;
    if (local_68 != 0) {
LAB_0048193e:
      uVar3 = *(undefined4 *)((long)param_2 + 0xc);
      sqlite3VdbeAddOp3(plVar5,0x3b,local_68,iVar9 + 4,0);
      sqlite3VdbeAddOp3(plVar5,0x22,uVar3,0,0);
      local_68 = sqlite3VdbeAddOp4Int(plVar5,0x27,uVar3,0,iVar18 + iVar1,iVar15 - iVar1);
      sqlite3VdbeAddOp3(plVar5,0x80,uVar3,0,0);
    }
    if (local_54 != 0) goto LAB_00481528;
  }
  puVar6 = (undefined4 *)param_2[5];
  iVar15 = *(int *)(param_2 + 1);
  lVar7 = param_1[2];
  local_54 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = local_54;
  if (puVar6 != (undefined4 *)0x0) {
    sqlite3ExprCodeExprList_isra_0
              (param_1,*(undefined8 *)(param_3 + 0x20),*puVar6,0,*(undefined1 *)(puVar6 + 1));
  }
  sqlite3VdbeAddOp3(lVar7,0x5f,iVar18 + iVar15,iVar8 - iVar15,local_54);
LAB_00481528:
  sqlite3VdbeAddOp4Int
            (plVar5,(*(byte *)((long)param_2 + 0x24) & 1) + 0x88,
             *(undefined4 *)((long)param_2 + 0xc),local_54,iVar18 + iVar1,iVar8 - iVar1);
  if (local_68 != 0) {
    iVar15 = *(int *)(param_2 + 4);
    if (iVar15 == 0) {
      iVar15 = (int)plVar5[0x13];
    }
    if (local_68 < 0) {
      local_68 = (int)plVar5[0x13] + -1;
    }
    puVar12 = &dummy_68;
    if (*(char *)(*plVar5 + 99) == '\0') {
      puVar12 = (undefined1 *)(plVar5[0x12] + (long)local_68 * 0x18);
    }
    *(int *)(puVar12 + 8) = iVar15;
  }
  return;
}

