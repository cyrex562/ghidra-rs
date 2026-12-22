
undefined8 sqlite3ResolveExprListNames(undefined8 *param_1,int *param_2)

{
  uint uVar1;
  long lVar2;
  int iVar3;
  undefined8 uVar4;
  uint uVar5;
  long *plVar6;
  int iVar7;
  long in_FS_OFFSET;
  long *local_78;
  code *local_70;
  code *pcStack_68;
  undefined8 local_60;
  undefined8 *local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 != (int *)0x0) {
    local_78 = (long *)*param_1;
    uVar5 = *(uint *)(param_1 + 5);
    iVar7 = *param_2;
    local_60 = 0;
    *(uint *)(param_1 + 5) = uVar5 & 0xf7ff6fef;
    local_70 = resolveExprStep;
    pcStack_68 = resolveSelectStep;
    local_50 = param_1;
    if (0 < iVar7) {
      uVar5 = uVar5 & 0x8009010;
      plVar6 = (long *)(param_2 + 2);
      iVar7 = 0;
      do {
        lVar2 = *plVar6;
        if (lVar2 != 0) {
          iVar3 = *(int *)(lVar2 + 0x28) + *(int *)((long)local_78 + 0x114);
          *(int *)((long)local_78 + 0x114) = iVar3;
          if (*(int *)(*local_78 + 0x94) < iVar3) {
            sqlite3ErrorMsg(local_78,"Expression tree is too large (maximum depth %d)");
          }
          else {
            walkExpr(&local_78,lVar2);
            *(int *)((long)local_78 + 0x114) =
                 *(int *)((long)local_78 + 0x114) - *(int *)(lVar2 + 0x28);
            uVar1 = *(uint *)(param_1 + 5);
            if ((uVar1 & 0x8009010) != 0) {
              uVar5 = uVar5 | uVar1 & 0x8009010;
              *(uint *)(lVar2 + 4) = *(uint *)(lVar2 + 4) | uVar1 & 0x8010;
              *(uint *)(param_1 + 5) = uVar1 & 0xf7ff6fef;
            }
            if ((int)local_78[6] < 1) goto LAB_00437c2f;
          }
          uVar4 = 2;
          goto LAB_00437c79;
        }
LAB_00437c2f:
        iVar7 = iVar7 + 1;
        plVar6 = plVar6 + 3;
      } while (iVar7 < *param_2);
      uVar5 = uVar5 | *(uint *)(param_1 + 5);
    }
    *(uint *)(param_1 + 5) = uVar5;
  }
  uVar4 = 0;
LAB_00437c79:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

