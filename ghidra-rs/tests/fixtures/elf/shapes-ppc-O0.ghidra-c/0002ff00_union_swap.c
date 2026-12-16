
undefined4 union_swap(undefined4 param_1)

{
  undefined2 uVar1;
  undefined4 local_c;
  
  local_c._0_1_ = (undefined1)((uint)param_1 >> 0x18);
  local_c._3_1_ = (undefined1)param_1;
  local_c._1_1_ = (undefined1)((uint)param_1 >> 0x10);
  local_c._2_1_ = (undefined1)((uint)param_1 >> 8);
  uVar1 = CONCAT11((undefined1)local_c,local_c._2_1_);
  local_c = CONCAT22(uVar1,CONCAT11(local_c._1_1_,local_c._0_1_));
  return local_c;
}

