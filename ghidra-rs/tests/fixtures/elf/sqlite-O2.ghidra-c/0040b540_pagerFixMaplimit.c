
void pagerFixMaplimit(long param_1)

{
  long *plVar1;
  code *pcVar2;
  long in_FS_OFFSET;
  long local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  plVar1 = *(long **)(param_1 + 0x48);
  if (((int *)*plVar1 != (int *)0x0) && (2 < *(int *)*plVar1)) {
    local_18 = *(long *)(param_1 + 0xa0);
    pcVar2 = getPageError;
    *(bool *)(param_1 + 0x1b) = 0 < local_18;
    if ((*(int *)(param_1 + 0x30) == 0) && (pcVar2 = getPageMMap, local_18 < 1)) {
      pcVar2 = getPageNormal;
    }
    *(code **)(param_1 + 0x108) = pcVar2;
    if (*plVar1 != 0) {
      (**(code **)(*plVar1 + 0x50))(plVar1,0x12,&local_18);
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

