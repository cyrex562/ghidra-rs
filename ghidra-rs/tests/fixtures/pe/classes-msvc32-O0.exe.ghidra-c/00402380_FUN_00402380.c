
int __thiscall FUN_00402380(void *this,int param_1,undefined4 param_2)

{
  uint uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  allocator<std::_Container_proxy> *local_58;
  int local_54;
  uint local_50;
  int local_4c;
  int local_48;
  int local_44;
  uint local_40;
  int *local_3c;
  int local_38;
  uint local_34;
  int *local_30;
  uint local_2c;
  int *local_28;
  int *local_24;
  int local_20;
  int *local_1c;
  allocator<std::_Container_proxy> *local_18;
  int local_14;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_0040571d;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  local_1c = this;
  local_18 = (allocator<std::_Container_proxy> *)FUN_00403a50(this);
  local_30 = local_1c;
  local_24 = local_1c;
  local_28 = local_1c + 1;
  local_20 = param_1 - *local_1c >> 2;
  local_34 = *local_28 - *local_1c >> 2;
  uVar1 = FUN_00404120(local_1c);
  if (local_34 == uVar1) {
    FUN_00403e00();
  }
  local_40 = local_34 + 1;
  local_2c = FUN_004038b0(local_1c,local_40);
  local_54 = FUN_00401ef0(local_18,&local_2c);
  local_4c = local_54 + 4 + local_20 * 4;
  local_58 = local_18;
  local_50 = local_2c;
  local_8 = 0;
  local_3c = &local_4c;
  local_48 = local_4c;
  local_38 = local_4c;
  local_14 = local_54;
  uVar2 = FUN_004021d0(param_2);
  uVar3 = FUN_004021d0(local_14 + local_20 * 4);
  construct<>(local_18,uVar3,uVar2);
  *local_3c = local_14 + local_20 * 4;
  if (param_1 == *local_28) {
    FUN_00402960(*local_24,*local_28,local_14);
  }
  else {
    FUN_00402960(*local_24,param_1,local_14);
    *local_3c = local_14;
    FUN_00402960(param_1,*local_28,local_14 + 4 + local_20 * 4);
  }
  local_54 = 0;
  FUN_00403910(local_1c,local_14,local_40,local_2c);
  local_44 = local_14 + local_20 * 4;
  local_8 = 0xffffffff;
  FUN_004033a0((int)&local_58);
  ExceptionList = local_10;
  return local_44;
}

