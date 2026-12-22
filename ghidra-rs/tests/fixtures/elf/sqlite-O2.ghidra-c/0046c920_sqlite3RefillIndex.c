
void sqlite3RefillIndex(long *param_1,undefined8 *param_2,int param_3)

{
  int iVar1;
  int iVar2;
  undefined8 *puVar3;
  long lVar4;
  long lVar5;
  byte bVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  undefined8 *puVar10;
  int *piVar11;
  long *plVar12;
  long *plVar13;
  undefined8 *puVar14;
  undefined2 uVar15;
  undefined1 *puVar16;
  long lVar17;
  int iVar18;
  long in_FS_OFFSET;
  int local_58;
  int local_54;
  uint local_44;
  long local_40;
  
  iVar1 = *(int *)((long)param_1 + 0x34);
  puVar3 = (undefined8 *)param_2[3];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar4 = param_2[6];
  *(int *)((long)param_1 + 0x34) = iVar1 + 2;
  puVar14 = *(undefined8 **)(*param_1 + 0x20);
  if (lVar4 == 0) {
    local_58 = -0x8000;
    puVar14 = puVar14 + -0x20000;
    lVar17 = -0x100000;
LAB_0046cf8a:
    iVar7 = sqlite3AuthCheck(param_1,0x1b,*param_2,0,*puVar14);
    if (iVar7 == 0) {
LAB_0046c9e5:
      if (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + 8 + lVar17) + 0x11) != '\0') {
        lockTable(param_1,local_58,*(undefined4 *)(puVar3 + 5),1,*puVar3);
      }
LAB_0046ca03:
      plVar13 = (long *)param_1[2];
      if (plVar13 == (long *)0x0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        plVar13 = (long *)sqlite3VdbeCreate(param_1);
        if (plVar13 == (long *)0x0) goto LAB_0046c9ae;
      }
      iVar7 = iVar1 + 1;
      local_54 = param_3;
      if (param_3 < 0) {
        local_54 = *(int *)(param_2 + 0xb);
      }
      piVar11 = (int *)sqlite3KeyInfoOfIndex(param_1,param_2);
      iVar2 = *(int *)((long)param_1 + 0x34);
      *(int *)((long)param_1 + 0x34) = iVar2 + 1;
      if (piVar11 != (int *)0x0) {
        *piVar11 = *piVar11 + 1;
      }
      sqlite3VdbeAddOp4(plVar13,0x75,iVar2,0,*(undefined2 *)((long)param_2 + 0x5e),piVar11,
                        0xfffffffffffffff7);
      sqlite3OpenTable(param_1,iVar1,local_58,puVar3,100);
      iVar8 = (int)plVar13[0x13];
      if (iVar8 < *(int *)((long)plVar13 + 0x9c)) {
        lVar17 = (long)iVar8;
        iVar9 = iVar8 + 1;
        lVar4 = plVar13[0x12];
        *(int *)(plVar13 + 0x13) = iVar9;
        *(int *)(lVar4 + 4 + lVar17 * 0x18) = iVar1;
        *(undefined8 *)(lVar4 + 8 + lVar17 * 0x18) = 0;
        *(undefined8 *)(lVar4 + 0x10 + lVar17 * 0x18) = 0;
        *(undefined4 *)(lVar4 + lVar17 * 0x18) = 0x26;
      }
      else {
        iVar8 = growOp3(plVar13,0x26,iVar1,0,0);
        iVar9 = iVar8 + 1;
      }
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar18 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar18;
      }
      else {
        bVar6 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar6;
        iVar18 = *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200);
      }
      plVar12 = (long *)param_1[0x14];
      if ((long *)param_1[0x14] == (long *)0x0) {
        plVar12 = param_1;
      }
      *(undefined1 *)(plVar12 + 4) = 1;
      sqlite3GenerateIndexKey(param_1,param_2,iVar1,iVar18,0,&local_44,0,0);
      sqlite3VdbeAddOp3(plVar13,0x89,iVar2,iVar18,0);
      if (local_44 != 0) {
        lVar4 = *(long *)(param_1[2] + 0x18);
        if (*(int *)(lVar4 + 0x44) + *(int *)(lVar4 + 0x48) < 0) {
          resizeResolveLabel();
        }
        else {
          *(undefined4 *)(*(long *)(lVar4 + 0x50) + (long)(int)~local_44 * 4) =
               *(undefined4 *)(param_1[2] + 0x98);
        }
      }
      sqlite3VdbeAddOp3(plVar13,5,iVar1,iVar9,0);
      if (iVar8 < 0) {
        iVar8 = (int)plVar13[0x13] + -1;
      }
      puVar16 = &dummy_68;
      if (*(char *)(*plVar13 + 99) == '\0') {
        puVar16 = (undefined1 *)(plVar13[0x12] + (long)iVar8 * 0x18);
      }
      *(int *)(puVar16 + 8) = (int)plVar13[0x13];
      if (param_3 < 0) {
        sqlite3VdbeAddOp3(plVar13,0x8f,local_54,local_58,0);
        sqlite3VdbeAddOp4(plVar13,0x65,iVar7,local_54,local_58,piVar11,0xfffffffffffffff7);
        uVar15 = 1;
      }
      else {
        sqlite3VdbeAddOp4(plVar13,0x65,iVar7,local_54,local_58,piVar11,0xfffffffffffffff7);
        uVar15 = 0x11;
      }
      iVar8 = (int)plVar13[0x13];
      if (0 < iVar8) {
        *(undefined2 *)(plVar13[0x12] + ((long)iVar8 * 3 + -3) * 8 + 2) = uVar15;
      }
      if (iVar8 < *(int *)((long)plVar13 + 0x9c)) {
        local_58 = iVar8 + 1;
        *(int *)(plVar13 + 0x13) = local_58;
        lVar17 = (long)iVar8;
        lVar4 = plVar13[0x12];
        *(int *)(lVar4 + 4 + lVar17 * 0x18) = iVar2;
        *(undefined8 *)(lVar4 + 8 + lVar17 * 0x18) = 0;
        *(undefined8 *)(lVar4 + 0x10 + lVar17 * 0x18) = 0;
        *(undefined4 *)(lVar4 + lVar17 * 0x18) = 0x24;
      }
      else {
        iVar8 = growOp3(plVar13,0x24,iVar2,0,0);
        local_58 = (int)plVar13[0x13];
      }
      if (*(char *)((long)param_2 + 0x62) == '\0') {
        plVar12 = (long *)param_1[0x14];
        if ((long *)param_1[0x14] == (long *)0x0) {
          plVar12 = param_1;
        }
        *(undefined1 *)((long)plVar12 + 0x21) = 1;
      }
      else {
        if (local_58 < *(int *)((long)plVar13 + 0x9c)) {
          lVar17 = (long)local_58;
          lVar4 = plVar13[0x12];
          *(int *)(plVar13 + 0x13) = local_58 + 1;
          *(undefined8 *)(lVar4 + lVar17 * 0x18) = 0xb;
          *(undefined8 *)(lVar4 + 8 + lVar17 * 0x18) = 1;
          *(undefined8 *)(lVar4 + 0x10 + lVar17 * 0x18) = 0;
          iVar9 = local_58;
          local_58 = local_58 + 1;
        }
        else {
          iVar9 = growOp3(plVar13,0xb,0,1,0);
          local_58 = (int)plVar13[0x13];
        }
        sqlite3VdbeAddOp4Int(plVar13,0x82,iVar2,iVar9,iVar18,*(undefined2 *)((long)param_2 + 0x5e));
        sqlite3UniqueConstraint(param_1,2,param_2);
        if (iVar9 < 0) {
          iVar9 = (int)plVar13[0x13] + -1;
        }
        puVar16 = &dummy_68;
        if (*(char *)(*plVar13 + 99) == '\0') {
          puVar16 = (undefined1 *)(plVar13[0x12] + (long)iVar9 * 0x18);
        }
        *(int *)(puVar16 + 8) = (int)plVar13[0x13];
      }
      sqlite3VdbeAddOp3(plVar13,0x83,iVar2,iVar18,iVar7);
      if ((*(byte *)((long)param_2 + 100) & 2) == 0) {
        sqlite3VdbeAddOp3(plVar13,0x87,iVar7,0,0);
      }
      sqlite3VdbeAddOp3(plVar13,0x88,iVar7,iVar18,0);
      if (0 < (int)plVar13[0x13]) {
        *(undefined2 *)(plVar13[0x12] + ((long)(int)plVar13[0x13] * 3 + -3) * 8 + 2) = 0x10;
      }
      if (iVar18 != 0) {
        bVar6 = *(byte *)((long)param_1 + 0x1f);
        if (bVar6 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar6 + 1;
          *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200) = iVar18;
        }
      }
      sqlite3VdbeAddOp3(plVar13,3,iVar2,local_58,0);
      if (iVar8 < 0) {
        iVar8 = (int)plVar13[0x13] + -1;
      }
      puVar16 = &dummy_68;
      if (*(char *)(*plVar13 + 99) == '\0') {
        puVar16 = (undefined1 *)(plVar13[0x12] + (long)iVar8 * 0x18);
      }
      *(int *)(puVar16 + 8) = (int)plVar13[0x13];
      sqlite3VdbeAddOp3(plVar13,0x78,iVar1,0,0);
      sqlite3VdbeAddOp3(plVar13,0x78,iVar7,0,0);
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3VdbeAddOp3(plVar13,0x78,iVar2,0,0);
        return;
      }
      goto LAB_0046d055;
    }
  }
  else {
    if (lVar4 == puVar14[3]) {
      local_58 = 0;
      lVar17 = 0;
      goto LAB_0046cf8a;
    }
    lVar5 = 1;
    do {
      lVar17 = lVar5;
      puVar10 = puVar14 + 4;
      plVar13 = puVar14 + 7;
      lVar5 = lVar17 + 1;
      puVar14 = puVar10;
    } while (lVar4 != *plVar13);
    iVar7 = sqlite3AuthCheck(param_1,0x1b,*param_2,0,*puVar10);
    if (iVar7 == 0) {
      local_58 = (int)lVar17;
      if (local_58 != 1) {
        lVar17 = lVar17 << 5;
        goto LAB_0046c9e5;
      }
      goto LAB_0046ca03;
    }
  }
LAB_0046c9ae:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_0046d055:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

