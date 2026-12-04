
undefined4 union_swap(undefined4 param_1)

{
  undefined1 uVar1;
  undefined1 uVar2;
  long in_FS_OFFSET;
  undefined4 local_14;
  
  local_14._0_1_ = (undefined1)param_1;
  uVar1 = (undefined1)local_14;
  local_14._3_1_ = (undefined1)((uint)param_1 >> 0x18);
  local_14._1_1_ = (undefined1)((uint)param_1 >> 8);
  uVar2 = local_14._1_1_;
  local_14._2_1_ = (undefined1)((uint)param_1 >> 0x10);
  local_14._0_2_ = CONCAT11(local_14._2_1_,local_14._3_1_);
  local_14 = CONCAT13(uVar1,CONCAT12(uVar2,(undefined2)local_14));
  if (*(long *)(in_FS_OFFSET + 0x28) != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_14;
}

