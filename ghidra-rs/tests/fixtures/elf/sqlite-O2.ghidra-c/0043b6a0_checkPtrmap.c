
void checkPtrmap(undefined8 *param_1,ulong param_2,char param_3,int param_4)

{
  int iVar1;
  long in_FS_OFFSET;
  char local_35;
  int local_34;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = ptrmapGet(*param_1,param_2,&local_35,&local_34);
  if (iVar1 == 0) {
    if ((local_35 != param_3) || (param_4 != local_34)) {
      checkAppendMsg(param_1,"Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",
                     param_2 & 0xffffffff,param_3,param_4,local_35,local_34);
    }
    if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
      return;
    }
  }
  else {
    if ((iVar1 == 7) || (iVar1 == 0xc0a)) {
      *(undefined4 *)((long)param_1 + 0x24) = 1;
    }
    if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
      checkAppendMsg(param_1,"Failed to read ptrmap key=%d",param_2 & 0xffffffff);
      return;
    }
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

