
u64 __atomic_fetch_add_8(u64 *ptr,u64 val)

{
  int iVar1;
  int iVar2;
  u64 uVar3;
  int in__r5;
  ulonglong in_r6;
  longlong lVar4;
  int *piVar5;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u64 value@[???] */
  lVar4 = ZEXT48(&spinlocks) + (ZEXT48(ptr) & 0x1f8) * 8;
  do {
    do {
      piVar5 = (int *)lVar4;
      iVar1 = *piVar5;
      if (in_RESERVE != '\0') {
        iVar2 = storeWordConditionalIndexed(1,0,lVar4);
        *piVar5 = iVar2;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar1 == 0) << 1;
    sync(1);
  } while (iVar1 != 0);
  uVar3 = *ptr;
  *(uint *)((int)ptr + 4) = (uint)*ptr + (int)in_r6;
  *(uint *)ptr = *(int *)ptr + in__r5 + (uint)CARRY8((ulonglong)(uint)*ptr,in_r6);
  sync(1);
  *piVar5 = 0;
  return uVar3;
}

