
undefined8 unixAccess(undefined8 param_1,undefined8 param_2,int param_3,uint *param_4)

{
  int iVar1;
  uint uVar2;
  long in_FS_OFFSET;
  undefined1 local_a8 [24];
  uint local_90;
  long local_78;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_3 == 0) {
    iVar1 = (*(code *)PTR_stat64_004db268)(param_2,local_a8);
    uVar2 = 0;
    if ((iVar1 == 0) && (uVar2 = 1, (local_90 & 0xf000) == 0x8000)) {
      uVar2 = (uint)(0 < local_78);
    }
    *param_4 = uVar2;
  }
  else {
    iVar1 = (*(code *)PTR_access_004db238)(param_2,6);
    *param_4 = (uint)(iVar1 == 0);
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}

