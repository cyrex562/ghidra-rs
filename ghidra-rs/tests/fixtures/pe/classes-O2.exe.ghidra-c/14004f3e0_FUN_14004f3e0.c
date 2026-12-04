
int * FUN_14004f3e0(int *param_1,longlong param_2,undefined8 param_3)

{
  int *piVar1;
  longlong lVar2;
  int **ppiVar3;
  int iVar4;
  longlong *plVar5;
  ulonglong uVar6;
  int **local_a0;
  int **local_98;
  int **local_90;
  int *local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  int *local_48;
  
  local_90 = &local_48;
  iVar4 = *(int *)(param_2 + 0x18);
  plVar5 = *(longlong **)(param_2 + 0x10);
  *(longlong **)(param_1 + 2) = plVar5;
  local_88 = (int *)0x0;
  uStack_80 = 0;
  local_78 = 0;
  uStack_70 = 0;
  local_68 = 0;
  uStack_60 = 0;
  local_58 = 0;
  uStack_50 = 0;
  local_a0 = &local_88;
  local_98 = &local_88;
  local_48 = param_1;
  do {
    lVar2 = (**(code **)(*plVar5 + 0x18))(plVar5,param_3);
    if (*(char *)(lVar2 + 8) != '\r') {
      *(longlong **)(local_48 + 2) = plVar5;
      *local_48 = iVar4;
      if (local_a0 == &local_88) {
        return local_48;
      }
      goto LAB_14004f52e;
    }
    plVar5 = *(longlong **)(lVar2 + 0x10);
    if (*(int *)(lVar2 + 0x18) < iVar4) {
      iVar4 = *(int *)(lVar2 + 0x18);
    }
    if (local_98 == local_90) {
      uVar6 = (longlong)local_98 - (longlong)local_a0;
      if (local_a0 == &local_88) {
        ppiVar3 = malloc(uVar6 * 2);
        if (ppiVar3 == (int **)0x0) goto LAB_14004f54d;
        FUN_14000ff70(ppiVar3,local_a0,uVar6);
        local_a0 = ppiVar3;
      }
      else {
        local_a0 = realloc(local_a0,uVar6 * 2);
        if (local_a0 == (int **)0x0) {
LAB_14004f54d:
          *(longlong **)(local_48 + 2) = plVar5;
          *local_48 = iVar4;
                    /* WARNING: Subroutine does not return */
          abort();
        }
      }
      local_98 = (int **)((longlong)local_a0 + uVar6);
      local_90 = local_a0 + ((longlong)uVar6 >> 2);
    }
    ppiVar3 = local_98 + 1;
    *local_98 = (int *)plVar5;
    uVar6 = (longlong)ppiVar3 - (longlong)local_a0 >> 3;
    local_98 = ppiVar3;
  } while ((uVar6 < 2) ||
          (plVar5 != *(longlong **)((longlong)local_a0 + (uVar6 * 4 - 4 & 0xfffffffffffffff8))));
  *local_48 = iVar4;
  local_48[2] = 0;
  local_48[3] = 0;
  if (local_a0 != &local_88) {
LAB_14004f52e:
    piVar1 = local_48;
    free(local_a0);
    local_48 = piVar1;
  }
  return local_48;
}

