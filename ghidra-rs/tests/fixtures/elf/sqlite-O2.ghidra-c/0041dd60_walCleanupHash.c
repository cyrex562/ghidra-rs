
void walCleanupHash(long param_1)

{
  void *__s;
  int iVar1;
  ushort *puVar2;
  long in_FS_OFFSET;
  ushort *local_28;
  long local_20;
  int local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(int *)(param_1 + 0x58) != 0) {
    local_28 = (ushort *)0x0;
    iVar1 = walHashGet(param_1,(ulong)(*(int *)(param_1 + 0x58) + 0x1000) - 0xfdf >> 0xc,&local_28);
    if (iVar1 == 0) {
      local_18 = *(int *)(param_1 + 0x58) - local_18;
      puVar2 = local_28;
      do {
        if (local_18 < (int)(uint)*puVar2) {
          *puVar2 = 0;
        }
        puVar2 = puVar2 + 1;
      } while (local_28 + 0x2000 != puVar2);
      __s = (void *)(local_20 + (long)local_18 * 4);
      if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
        memset(__s,0,(long)((int)local_28 - (int)__s));
        return;
      }
      goto LAB_0041de22;
    }
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_0041de22:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

