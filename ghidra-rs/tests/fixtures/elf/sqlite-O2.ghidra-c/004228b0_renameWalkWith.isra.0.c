
void renameWalkWith_isra_0(long *param_1,int *param_2)

{
  long *plVar1;
  long lVar2;
  long *plVar3;
  long lVar4;
  int iVar5;
  long in_FS_OFFSET;
  long *local_78;
  undefined1 local_70 [16];
  undefined1 local_60 [16];
  undefined1 local_50 [16];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == (int *)0x0) goto LAB_00422981;
  plVar1 = (long *)*param_1;
  if (((*(byte *)(*(long *)(param_2 + 8) + 4) & 0x40) == 0) &&
     (lVar2 = sqlite3WithDup(*plVar1), lVar2 != 0)) {
    if (*plVar1 == 0) {
      plVar3 = (long *)sqlite3Malloc(0x18);
    }
    else {
      plVar3 = (long *)sqlite3DbMallocRawNN(*plVar1,0x18);
    }
    if (plVar3 == (long *)0x0) {
      sqlite3WithDelete_part_0(*plVar1,lVar2);
      iVar5 = *param_2;
      goto joined_r0x00422a81;
    }
    *plVar3 = plVar1[0x30];
    lVar4 = plVar1[6];
    plVar1[0x30] = (long)plVar3;
    plVar3[1] = lVar2;
    plVar3[2] = (long)sqlite3WithDelete;
    iVar5 = *param_2;
    if ((int)lVar4 != 0) {
      if (0 < iVar5) goto LAB_004228fd;
      goto LAB_00422a10;
    }
    lVar4 = plVar1[0x2f];
    *(long *)(lVar2 + 8) = lVar4;
    plVar1[0x2f] = lVar2;
    if (0 < iVar5) goto LAB_004228fd;
  }
  else {
    iVar5 = *param_2;
joined_r0x00422a81:
    if (iVar5 < 1) goto LAB_00422981;
    lVar2 = 0;
LAB_004228fd:
    plVar3 = (long *)(param_2 + 6);
    iVar5 = 0;
    do {
      lVar4 = plVar3[1];
      local_70 = (undefined1  [16])0x0;
      local_60 = (undefined1  [16])0x0;
      local_50 = (undefined1  [16])0x0;
      local_78 = plVar1;
      if (lVar2 != 0) {
        sqlite3SelectPrep(plVar1,lVar4,&local_78);
      }
      if (*(char *)(*local_78 + 99) != '\0') goto LAB_00422981;
      sqlite3WalkSelect(param_1,lVar4);
      if (*plVar3 != 0) {
        sqlite3RenameExprlistUnmap_part_0(plVar1);
      }
      iVar5 = iVar5 + 1;
      plVar3 = plVar3 + 6;
    } while (iVar5 < *param_2);
    if (lVar2 == 0) goto LAB_00422981;
LAB_00422a10:
    if (plVar1[0x2f] != lVar2) goto LAB_00422981;
    lVar4 = *(long *)(lVar2 + 8);
  }
  plVar1[0x2f] = lVar4;
LAB_00422981:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

