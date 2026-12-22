
int resolveOrderByTermToExprList(long *param_1,long param_2,long param_3)

{
  undefined1 uVar1;
  long lVar2;
  int *piVar3;
  int iVar4;
  int iVar5;
  long *plVar6;
  long in_FS_OFFSET;
  long *local_68;
  undefined8 local_60;
  int *local_58;
  undefined1 local_50 [16];
  undefined4 local_40;
  undefined1 auStack_3c [12];
  long local_30;
  
  lVar2 = *param_1;
  piVar3 = *(int **)(param_2 + 0x20);
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_60 = *(undefined8 *)(param_2 + 0x28);
  uVar1 = *(undefined1 *)(lVar2 + 0x67);
  *(undefined1 *)(lVar2 + 0x67) = 1;
  auStack_3c = SUB1612((undefined1  [16])0x0,4);
  local_40 = 0x80081;
  local_50 = (undefined1  [16])0x0;
  local_68 = param_1;
  local_58 = piVar3;
  iVar4 = sqlite3ResolveExprNames(&local_68,param_3);
  *(undefined1 *)(lVar2 + 0x67) = uVar1;
  if ((iVar4 == 0) && (0 < *piVar3)) {
    iVar4 = 0;
    plVar6 = (long *)(piVar3 + 2);
    do {
      lVar2 = *plVar6;
      if ((lVar2 != 0) && (param_3 != 0)) {
        iVar5 = sqlite3ExprCompare_part_0(0,lVar2,param_3,0xffffffff);
        if (iVar5 == 2) goto LAB_0043e389;
LAB_0043e3a4:
        iVar4 = iVar4 + 1;
        goto LAB_0043e3a7;
      }
      if (lVar2 == param_3) goto LAB_0043e3a4;
LAB_0043e389:
      iVar4 = iVar4 + 1;
      plVar6 = plVar6 + 3;
    } while (iVar4 < *piVar3);
  }
  iVar4 = 0;
LAB_0043e3a7:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4;
}

