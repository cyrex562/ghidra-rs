
int pager_truncate(long param_1,uint param_2)

{
  long lVar1;
  ulong uVar2;
  int iVar3;
  int iVar4;
  void *pvVar5;
  long lVar6;
  size_t __n;
  long in_FS_OFFSET;
  long local_28;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  iVar3 = 0;
  if ((**(long **)(param_1 + 0x48) == 0) || ((byte)(*(char *)(param_1 + 0x15) - 1U) < 3))
  goto LAB_00405373;
  uVar2 = *(ulong *)(param_1 + 0xc0);
  iVar3 = (**(code **)(**(long **)(param_1 + 0x48) + 0x30))();
  if (iVar3 != 0) goto LAB_00405373;
  __n = (size_t)(int)uVar2;
  lVar6 = param_2 * __n;
  if (local_28 == lVar6) goto LAB_00405373;
  if (lVar6 < local_28) {
    iVar4 = (**(code **)(**(long **)(param_1 + 0x48) + 0x20))(*(long **)(param_1 + 0x48),lVar6);
LAB_004053e8:
    if (iVar4 != 0) {
      iVar3 = iVar4;
      goto LAB_00405373;
    }
  }
  else if ((long)(local_28 + __n) <= lVar6) {
    pvVar5 = memset(*(void **)(param_1 + 0x110),0,__n);
    iVar4 = (**(code **)(**(long **)(param_1 + 0x48) + 0x18))
                      (*(long **)(param_1 + 0x48),pvVar5,uVar2 & 0xffffffff,lVar6 - __n);
    goto LAB_004053e8;
  }
  *(uint *)(param_1 + 0x28) = param_2;
LAB_00405373:
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

