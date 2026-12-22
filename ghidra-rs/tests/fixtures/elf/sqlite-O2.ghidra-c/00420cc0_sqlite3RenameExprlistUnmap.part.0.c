
void sqlite3RenameExprlistUnmap_part_0(long param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  long *plVar3;
  long *plVar4;
  long in_FS_OFFSET;
  long local_68;
  code *local_60;
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_60 = renameUnmapExprCb;
  local_58 = (undefined1  [16])0x0;
  local_48 = (undefined1  [16])0x0;
  local_68 = param_1;
  if (param_2 != (int *)0x0) {
    iVar1 = *param_2;
    if (iVar1 < 1) goto LAB_00420db0;
    plVar4 = (long *)(param_2 + 2);
    do {
      if ((*plVar4 != 0) && (iVar2 = walkExpr(&local_68), iVar2 != 0)) break;
      plVar4 = plVar4 + 3;
    } while (plVar4 != (long *)(param_2 + (ulong)(iVar1 - 1) * 6 + 8));
  }
  iVar1 = *param_2;
  plVar4 = (long *)(param_2 + 4);
  iVar2 = 0;
  if (0 < iVar1) {
    do {
      if (((*(byte *)((long)param_2 + (long)iVar2 * 0x18 + 0x19) & 3) == 0) &&
         (plVar3 = *(long **)(param_1 + 0x188), plVar3 != (long *)0x0)) {
        do {
          if (*plVar4 == *plVar3) {
            *plVar3 = 0;
            break;
          }
          plVar3 = (long *)plVar3[3];
        } while (plVar3 != (long *)0x0);
      }
      plVar4 = plVar4 + 3;
      iVar2 = iVar2 + 1;
    } while (iVar2 != iVar1);
  }
LAB_00420db0:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

