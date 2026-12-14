
long union_swap(undefined4 param_1)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined4 local_18;
  
  gp = &__global_pointer_;
  local_18._0_1_ = (undefined1)param_1;
  uVar1 = (undefined1)local_18;
  local_18._3_1_ = (undefined1)((uint)param_1 >> 0x18);
  local_18._1_1_ = (undefined1)((uint)param_1 >> 8);
  uVar2 = local_18._1_1_;
  local_18._2_1_ = (undefined1)((uint)param_1 >> 0x10);
  local_18._0_2_ = CONCAT11(local_18._2_1_,local_18._3_1_);
  local_18 = CONCAT13(uVar1,CONCAT12(uVar2,(undefined2)local_18));
  return (long)local_18;
}

