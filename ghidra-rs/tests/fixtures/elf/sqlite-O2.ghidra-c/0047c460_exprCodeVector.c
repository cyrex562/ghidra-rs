
ulong exprCodeVector(long param_1,char *param_2,undefined4 *param_3)

{
  uint uVar1;
  char cVar2;
  long lVar3;
  ulong uVar4;
  char cVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  long in_FS_OFFSET;
  undefined1 local_78 [8];
  code *local_70;
  code *pcStack_68;
  short local_54;
  undefined4 local_50;
  long local_40;
  
  cVar2 = *param_2;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (cVar2 == -0x51) {
    cVar5 = param_2[2];
    if (cVar5 != -0x50) goto LAB_0047c492;
LAB_0047c4d9:
    iVar7 = **(int **)(param_2 + 0x20);
    if (iVar7 != 1) {
      *param_3 = 0;
LAB_0047c50f:
      uVar1 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + iVar7;
      if (0 < iVar7) {
        iVar8 = 0;
LAB_0047c583:
        do {
          iVar6 = uVar1 + iVar8;
          lVar3 = *(long *)(*(long *)(param_2 + 0x20) + (long)iVar8 * 0x18 + 8);
          if (*(char *)(param_1 + 0x23) != '\0') {
            local_50 = 0;
            local_54 = 2;
            local_70 = exprNodeIsConstant;
            pcStack_68 = sqlite3SelectWalkFail;
            if ((lVar3 == 0) || (walkExpr(local_78), local_54 != 0)) {
              iVar8 = iVar8 + 1;
              sqlite3ExprCodeRunJustOnce(param_1);
              if (iVar8 == iVar7) break;
              goto LAB_0047c583;
            }
          }
          iVar8 = iVar8 + 1;
          sqlite3ExprCodeCopy(param_1,lVar3,iVar6);
        } while (iVar8 != iVar7);
      }
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        return (ulong)uVar1;
      }
      goto LAB_0047c631;
    }
  }
  else {
    cVar5 = cVar2;
    if (cVar2 == -0x50) goto LAB_0047c4d9;
LAB_0047c492:
    if ((cVar5 == -0x77) && (iVar7 = **(int **)(*(long *)(param_2 + 0x20) + 0x20), iVar7 != 1)) {
      *param_3 = 0;
      if (cVar2 == -0x77) {
        if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
          uVar4 = sqlite3CodeSubselect(param_1,param_2);
          return uVar4;
        }
        goto LAB_0047c631;
      }
      goto LAB_0047c50f;
    }
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    uVar4 = sqlite3ExprCodeTemp(param_1,param_2,param_3);
    return uVar4;
  }
LAB_0047c631:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

