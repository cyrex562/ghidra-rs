
int generateOutputSubroutine
              (long *param_1,long param_2,long param_3,byte *param_4,undefined4 param_5,uint param_6
              ,int *param_7,undefined4 param_8)

{
  char cVar1;
  int iVar2;
  int iVar3;
  long *plVar4;
  long lVar5;
  byte bVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  long lVar10;
  undefined1 *puVar11;
  undefined4 uVar12;
  int local_48;
  int local_44;
  
  iVar2 = *(int *)((long)param_1 + 0x44);
  plVar4 = (long *)param_1[2];
  iVar8 = iVar2 + -1;
  iVar3 = (int)plVar4[0x13];
  *(int *)((long)param_1 + 0x44) = iVar8;
  if (param_6 != 0) {
    if (iVar3 < *(int *)((long)plVar4 + 0x9c)) {
      *(int *)(plVar4 + 0x13) = iVar3 + 1;
      lVar10 = (long)iVar3;
      lVar5 = plVar4[0x12];
      *(undefined4 *)(lVar5 + 0xc + lVar10 * 0x18) = 0;
      *(undefined8 *)(lVar5 + 0x10 + lVar10 * 0x18) = 0;
      *(undefined4 *)(lVar5 + lVar10 * 0x18) = 0x14;
      *(ulong *)(lVar5 + 4 + lVar10 * 0x18) = (ulong)param_6;
      iVar9 = iVar3;
    }
    else {
      iVar9 = growOp3(plVar4,0x14,(ulong)param_6,0,0);
    }
    if (param_7 != (int *)0x0) {
      *param_7 = *param_7 + 1;
    }
    iVar7 = sqlite3VdbeAddOp4(plVar4,0x58,*(undefined4 *)(param_3 + 0xc),param_6 + 1,
                              *(undefined4 *)(param_3 + 0x10),param_7,0xfffffffffffffff7);
    sqlite3VdbeAddOp3(plVar4,0x10,iVar7 + 2,iVar8,iVar7 + 2);
    if (iVar9 < 0) {
      iVar9 = (int)plVar4[0x13] + -1;
    }
    puVar11 = &dummy_68;
    if (*(char *)(*plVar4 + 99) == '\0') {
      puVar11 = (undefined1 *)(plVar4[0x12] + (long)iVar9 * 0x18);
    }
    *(int *)(puVar11 + 8) = (int)plVar4[0x13];
    sqlite3VdbeAddOp3(plVar4,0x4e,*(undefined4 *)(param_3 + 0xc),param_6 + 1,
                      *(int *)(param_3 + 0x10) + -1);
    sqlite3VdbeAddOp3(plVar4,0x46,1,param_6,0);
  }
  if (*(char *)(*param_1 + 99) != '\0') {
    return 0;
  }
  if (*(int *)(param_2 + 0xc) < 1) {
    bVar6 = *param_4;
    uVar12 = *(undefined4 *)(param_3 + 0x10);
    if (bVar6 == 0xc) goto LAB_00422fc7;
LAB_00422ef9:
    if (bVar6 < 0xc) {
      if (bVar6 == 10) {
        sqlite3VdbeAddOp3(param_1[2],0x4d,*(undefined4 *)(param_3 + 0xc),
                          *(undefined4 *)(param_4 + 4),uVar12);
        iVar8 = *(int *)(param_2 + 8);
        goto joined_r0x0042323a;
      }
      if (bVar6 != 0xb) goto LAB_00423308;
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        local_48 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = local_48;
      }
      else {
        bVar6 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar6;
        local_48 = *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200);
      }
      sqlite3VdbeAddOp4(plVar4,0x5f,*(undefined4 *)(param_3 + 0xc),uVar12,local_48,
                        *(undefined8 *)(param_4 + 0x18),uVar12);
      sqlite3VdbeAddOp4Int
                (plVar4,0x88,*(undefined4 *)(param_4 + 4),local_48,*(undefined4 *)(param_3 + 0xc),
                 *(undefined4 *)(param_3 + 0x10));
      if (local_48 != 0) {
        bVar6 = *(byte *)((long)param_1 + 0x1f);
        if (bVar6 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar6 + 1;
          *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200) = local_48;
        }
      }
    }
    else if (bVar6 == 0xd) {
      iVar8 = *(int *)(param_4 + 0xc);
      if (iVar8 == 0) {
        iVar8 = sqlite3GetTempRange(param_1,uVar12);
        *(ulong *)(param_4 + 0xc) = CONCAT44(uVar12,iVar8);
        uVar12 = *(undefined4 *)(param_3 + 0x10);
      }
      sqlite3VdbeAddOp3(param_1[2],0x4d,*(undefined4 *)(param_3 + 0xc),iVar8,uVar12);
      sqlite3VdbeAddOp3(plVar4,0xe,*(undefined4 *)(param_4 + 4),0,0);
    }
    else {
LAB_00423308:
      sqlite3VdbeAddOp3(plVar4,0x52,*(undefined4 *)(param_3 + 0xc),uVar12,0);
    }
  }
  else {
    sqlite3VdbeAddOp3(plVar4,0x31,*(int *)(param_2 + 0xc),iVar8,1);
    bVar6 = *param_4;
    uVar12 = *(undefined4 *)(param_3 + 0x10);
    if (bVar6 != 0xc) goto LAB_00422ef9;
LAB_00422fc7:
    cVar1 = *(char *)((long)param_1 + 0x1f);
    if (cVar1 == '\0') {
      local_44 = (int)param_1[7] + 1;
      local_48 = local_44;
LAB_0042337a:
      local_44 = local_44 + 1;
      *(int *)(param_1 + 7) = local_44;
    }
    else {
      bVar6 = cVar1 - 1;
      *(byte *)((long)param_1 + 0x1f) = bVar6;
      local_48 = *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200);
      if (bVar6 == 0) {
        local_44 = (int)param_1[7];
        goto LAB_0042337a;
      }
      *(byte *)((long)param_1 + 0x1f) = cVar1 - 2U;
      local_44 = *(int *)((long)param_1 + (ulong)(byte)(cVar1 - 2U) * 4 + 200);
    }
    sqlite3VdbeAddOp3(plVar4,0x5f,*(undefined4 *)(param_3 + 0xc),uVar12,local_48);
    sqlite3VdbeAddOp3(plVar4,0x7d,*(undefined4 *)(param_4 + 4),local_44,0);
    sqlite3VdbeAddOp3(plVar4,0x7e,*(undefined4 *)(param_4 + 4),local_48,local_44);
    if (0 < (int)plVar4[0x13]) {
      *(undefined2 *)(plVar4[0x12] + ((long)(int)plVar4[0x13] * 3 + -3) * 8 + 2) = 8;
    }
    if (local_44 != 0) {
      bVar6 = *(byte *)((long)param_1 + 0x1f);
      if (7 < bVar6) goto LAB_00423231;
      *(byte *)((long)param_1 + 0x1f) = bVar6 + 1;
      *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200) = local_44;
    }
    if (local_48 != 0) {
      bVar6 = *(byte *)((long)param_1 + 0x1f);
      if (bVar6 < 8) {
        *(byte *)((long)param_1 + 0x1f) = bVar6 + 1;
        *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200) = local_48;
      }
    }
  }
LAB_00423231:
  iVar8 = *(int *)(param_2 + 8);
joined_r0x0042323a:
  if (iVar8 == 0) {
    lVar5 = plVar4[3];
    iVar8 = *(int *)(lVar5 + 0x44) + *(int *)(lVar5 + 0x48);
  }
  else {
    sqlite3VdbeAddOp3(plVar4,0x3c,iVar8,param_8,0);
    lVar5 = plVar4[3];
    iVar8 = *(int *)(lVar5 + 0x44) + *(int *)(lVar5 + 0x48);
  }
  if (iVar8 < 0) {
    resizeResolveLabel(lVar5,plVar4,-iVar2);
  }
  else {
    *(int *)(*(long *)(lVar5 + 0x50) + (long)-iVar2 * 4) = (int)plVar4[0x13];
  }
  sqlite3VdbeAddOp3(plVar4,0x42,param_5,0,0);
  return iVar3;
}

