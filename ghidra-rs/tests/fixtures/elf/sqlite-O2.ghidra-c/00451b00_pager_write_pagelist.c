
int pager_write_pagelist(long *param_1,long param_2)

{
  long lVar1;
  long lVar2;
  int iVar3;
  ulong uVar4;
  uint uVar5;
  long in_FS_OFFSET;
  bool bVar6;
  long local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(long *)param_1[9] == 0) &&
     (iVar3 = (**(code **)(*param_1 + 0x28))
                        (*param_1,0,(long *)param_1[9],
                         *(uint *)((long)param_1 + 0xb4) & 0x1087f7f | 0x1e,0), iVar3 != 0))
  goto LAB_00451bda;
  uVar4 = (ulong)*(uint *)(param_1 + 4);
  if (*(uint *)((long)param_1 + 0x2c) < *(uint *)(param_1 + 4)) {
    if ((*(long *)(param_2 + 0x20) != 0) ||
       (uVar5 = *(uint *)(param_2 + 0x30), *(uint *)((long)param_1 + 0x2c) < uVar5)) {
      local_38 = uVar4 * param_1[0x18];
      lVar1 = *(long *)param_1[9];
      if (lVar1 != 0) {
        (**(code **)(lVar1 + 0x50))((long *)param_1[9],5,&local_38);
        uVar4 = (ulong)*(uint *)(param_1 + 4);
      }
      *(int *)((long)param_1 + 0x2c) = (int)uVar4;
      goto LAB_00451b47;
    }
  }
  else {
    if (param_2 == 0) {
      iVar3 = 0;
      goto LAB_00451bda;
    }
LAB_00451b47:
    uVar5 = *(uint *)(param_2 + 0x30);
  }
  while( true ) {
    if (((uint)uVar4 < uVar5) || ((*(byte *)(param_2 + 0x34) & 0x10) != 0)) {
      param_2 = *(long *)(param_2 + 0x20);
      bVar6 = true;
      iVar3 = 0;
    }
    else {
      if (uVar5 == 1) {
        pager_write_changecounter_part_0(param_2);
        lVar1 = *(long *)(param_2 + 8);
        iVar3 = (**(code **)(*(long *)param_1[9] + 0x18))
                          ((long *)param_1[9],lVar1,(int)param_1[0x18]);
        lVar2 = *(long *)(lVar1 + 0x20);
        param_1[0x11] = *(long *)(lVar1 + 0x18);
        param_1[0x12] = lVar2;
      }
      else {
        iVar3 = (**(code **)(*(long *)param_1[9] + 0x18))
                          ((long *)param_1[9],*(undefined8 *)(param_2 + 8));
      }
      if (*(uint *)(param_1 + 5) < uVar5) {
        *(uint *)(param_1 + 5) = uVar5;
      }
      *(int *)(param_1 + 0x1f) = (int)param_1[0x1f] + 1;
      bVar6 = iVar3 == 0;
      if (param_1[0xe] != 0) {
        backupUpdate(param_1[0xe],uVar5,*(undefined8 *)(param_2 + 8));
      }
      param_2 = *(long *)(param_2 + 0x20);
    }
    if ((param_2 == 0) || (!bVar6)) break;
    uVar4 = (ulong)*(uint *)(param_1 + 4);
    uVar5 = *(uint *)(param_2 + 0x30);
  }
LAB_00451bda:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

