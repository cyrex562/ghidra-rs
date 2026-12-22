
void openStatTable(long *param_1,int param_2,undefined4 param_3,long param_4)

{
  undefined4 uVar1;
  long lVar2;
  undefined *puVar3;
  undefined8 uVar4;
  int iVar5;
  undefined8 *puVar6;
  long lVar7;
  long *plVar8;
  int iVar9;
  long lVar10;
  long in_FS_OFFSET;
  undefined4 local_50 [3];
  byte local_43 [3];
  long local_40;
  
  plVar8 = (long *)param_1[2];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar2 = *param_1;
  if (plVar8 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar2 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar8 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar8 == (long *)0x0) goto LAB_004abe0a;
  }
  lVar10 = 0;
  puVar6 = (undefined8 *)((long)param_2 * 0x20 + *(long *)(lVar2 + 0x20));
LAB_004abcc4:
  do {
    local_43[lVar10] = 0;
    puVar3 = (&aTable_27)[lVar10 * 2];
    uVar4 = *puVar6;
    lVar7 = sqlite3FindTable(lVar2,puVar3,uVar4);
    if (lVar7 == 0) {
      if (lVar10 == 0) {
        lVar10 = 1;
        sqlite3NestedParse(param_1,"CREATE TABLE %Q.%s(%s)",uVar4,puVar3,&DAT_004b8426);
        local_50[0] = *(undefined4 *)((long)param_1 + 0x7c);
        local_43[0] = 0x10;
        goto LAB_004abcc4;
      }
    }
    else {
      uVar1 = *(undefined4 *)(lVar7 + 0x28);
      local_50[lVar10] = uVar1;
      if ((param_2 != 1) &&
         (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + 8 + (long)param_2 * 0x20) + 0x11) != '\0'
         )) {
        lockTable(param_1,param_2,uVar1,1,puVar3);
      }
      if (param_4 == 0) {
        sqlite3VdbeAddOp3(plVar8,0x8f,uVar1,param_2,0);
      }
      else {
        sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",*puVar6,puVar3);
      }
    }
    lVar10 = lVar10 + 1;
  } while (lVar10 != 3);
  iVar5 = (int)plVar8[0x13];
  if (iVar5 < *(int *)((long)plVar8 + 0x9c)) {
    lVar10 = (long)iVar5;
    iVar9 = iVar5 + 1;
    lVar2 = plVar8[0x12];
    *(int *)(plVar8 + 0x13) = iVar9;
    *(undefined4 *)(lVar2 + 4 + lVar10 * 0x18) = param_3;
    *(undefined4 *)(lVar2 + 8 + lVar10 * 0x18) = local_50[0];
    *(int *)(lVar2 + 0xc + lVar10 * 0x18) = param_2;
    *(undefined8 *)(lVar2 + 0x10 + lVar10 * 0x18) = 0;
    *(undefined4 *)(lVar2 + lVar10 * 0x18) = 0x65;
  }
  else {
    iVar5 = growOp3(plVar8,0x65,param_3,local_50[0],param_2);
    iVar9 = (int)plVar8[0x13];
  }
  if (*(char *)(*plVar8 + 99) == '\0') {
    lVar2 = plVar8[0x12];
    *(undefined1 *)(lVar2 + 1 + (long)iVar5 * 0x18) = 0xfd;
    *(undefined4 *)(lVar2 + 0x10 + (long)iVar5 * 0x18) = 3;
  }
  if (0 < iVar9) {
    *(ushort *)(plVar8[0x12] + ((long)iVar9 * 3 + -3) * 8 + 2) = (ushort)local_43[0];
  }
LAB_004abe0a:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

