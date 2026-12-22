
int btreeGetPage(long *param_1,undefined8 param_2,long *param_3)

{
  long lVar1;
  undefined8 uVar2;
  int iVar3;
  undefined1 uVar4;
  int iVar5;
  long in_FS_OFFSET;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar3 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_28);
  if (iVar3 == 0) {
    lVar1 = *(long *)(local_28 + 0x10);
    iVar5 = (int)param_2;
    if (iVar5 != *(int *)(lVar1 + 4)) {
      uVar2 = *(undefined8 *)(local_28 + 8);
      *(long *)(lVar1 + 0x70) = local_28;
      *(long **)(lVar1 + 0x48) = param_1;
      *(undefined8 *)(lVar1 + 0x50) = uVar2;
      uVar4 = 0;
      if (iVar5 == 1) {
        uVar4 = 100;
      }
      *(int *)(lVar1 + 4) = iVar5;
      *(undefined1 *)(lVar1 + 9) = uVar4;
    }
    *param_3 = lVar1;
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

