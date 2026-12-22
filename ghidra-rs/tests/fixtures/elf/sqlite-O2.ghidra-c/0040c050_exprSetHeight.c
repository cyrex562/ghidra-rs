
void exprSetHeight(long param_1)

{
  long *plVar1;
  int iVar2;
  int *piVar3;
  long lVar4;
  bool bVar5;
  long *plVar6;
  long *plVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  long in_FS_OFFSET;
  int local_24;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_24 = 0;
  if ((*(long *)(param_1 + 0x10) != 0) &&
     (iVar9 = *(int *)(*(long *)(param_1 + 0x10) + 0x28), 0 < iVar9)) {
    local_24 = iVar9;
  }
  if ((*(long *)(param_1 + 0x18) != 0) &&
     (iVar9 = *(int *)(*(long *)(param_1 + 0x18) + 0x28), local_24 < iVar9)) {
    local_24 = iVar9;
  }
  uVar8 = *(uint *)(param_1 + 4);
  piVar3 = *(int **)(param_1 + 0x20);
  if ((uVar8 & 0x800) == 0) {
    iVar9 = local_24;
    if (piVar3 != (int *)0x0) {
      if (0 < *piVar3) {
        plVar6 = (long *)(piVar3 + 2);
        bVar5 = false;
        plVar1 = plVar6 + (long)*piVar3 * 3;
        plVar7 = plVar6;
        do {
          if ((*plVar7 != 0) && (iVar2 = *(int *)(*plVar7 + 0x28), iVar9 < iVar2)) {
            bVar5 = true;
            iVar9 = iVar2;
          }
          plVar7 = plVar7 + 3;
        } while (plVar1 != plVar7);
        if (!bVar5) {
          iVar9 = local_24;
        }
        uVar10 = 0;
        do {
          lVar4 = *plVar6;
          plVar6 = plVar6 + 3;
          uVar10 = uVar10 | *(uint *)(lVar4 + 4);
        } while (plVar1 != plVar6);
        uVar8 = uVar8 | uVar10 & 0x200104;
      }
      *(uint *)(param_1 + 4) = uVar8;
    }
  }
  else {
    heightOfSelect(piVar3,&local_24);
    iVar9 = local_24;
  }
  *(int *)(param_1 + 0x28) = iVar9 + 1;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

