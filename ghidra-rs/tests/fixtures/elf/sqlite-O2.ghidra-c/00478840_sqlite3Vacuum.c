
void sqlite3Vacuum(long *param_1,long param_2,long param_3)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  long *plVar5;
  long lVar6;
  undefined8 *puVar7;
  int iVar8;
  long in_FS_OFFSET;
  byte bVar9;
  long local_100;
  long *local_f8;
  undefined8 *puStack_f0;
  undefined1 local_e8 [16];
  undefined1 local_d8 [16];
  undefined8 local_c8;
  undefined8 local_b8 [15];
  long local_40;
  
  bVar9 = 0;
  plVar5 = (long *)param_1[2];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_100 = param_2;
  if (plVar5 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar5 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar5 == (long *)0x0) goto LAB_00478910;
  }
  if ((int)param_1[6] == 0) {
    if (local_100 == 0) {
      iVar1 = 0;
      lVar4 = 0;
      uVar2 = 1;
    }
    else {
      iVar1 = sqlite3TwoPartName(param_1,local_100,local_100,&local_100);
      if ((iVar1 + 1U & 0xfffffffd) == 0) goto LAB_00478910;
      uVar2 = 1 << ((byte)iVar1 & 0x1f);
      lVar4 = (long)iVar1 << 5;
    }
    iVar8 = 0;
    if (param_3 != 0) {
      puStack_f0 = local_b8;
      puVar7 = puStack_f0;
      for (lVar6 = 0xf; lVar6 != 0; lVar6 = lVar6 + -1) {
        *puVar7 = 0;
        puVar7 = puVar7 + (ulong)bVar9 * -2 + 1;
      }
      local_e8 = (undefined1  [16])0x0;
      local_c8 = 0;
      local_d8._0_12_ = ZEXT412(0x10000) << 0x40;
      local_d8._12_4_ = 0;
      local_f8 = param_1;
      iVar3 = sqlite3ResolveExprNames(&local_f8,param_3);
      if (iVar3 == 0) {
        iVar8 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar8;
        if (param_1[2] != 0) {
          sqlite3ExprCode_part_0(param_1,param_3,iVar8);
        }
      }
    }
    sqlite3VdbeAddOp3(plVar5,8,iVar1,iVar8,0);
    *(uint *)(plVar5 + 0x1a) = *(uint *)(plVar5 + 0x1a) | uVar2;
    if (*(char *)(*(long *)(*(long *)(*plVar5 + 0x20) + 8 + lVar4) + 0x11) != '\0') {
      *(uint *)((long)plVar5 + 0xd4) = *(uint *)((long)plVar5 + 0xd4) | uVar2;
    }
  }
LAB_00478910:
  if (param_3 != 0) {
    sqlite3ExprDeleteNN(*param_1,param_3);
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

