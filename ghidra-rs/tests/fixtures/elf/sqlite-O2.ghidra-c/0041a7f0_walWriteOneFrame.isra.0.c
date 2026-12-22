
void walWriteOneFrame_isra_0
               (undefined8 *param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,
               long param_5)

{
  int iVar1;
  long in_FS_OFFSET;
  undefined1 auStack_48 [24];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  walEncodeFrame(*param_1,param_3,param_4,param_2,auStack_48);
  iVar1 = walWriteToLog(param_1,auStack_48,0x18,param_5);
  if (iVar1 == 0) {
    walWriteToLog(param_1,param_2,*(undefined4 *)((long)param_1 + 0x1c),param_5 + 0x18);
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

