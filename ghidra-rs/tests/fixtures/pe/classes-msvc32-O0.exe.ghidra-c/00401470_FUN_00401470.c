
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

int __cdecl FUN_00401470(int param_1)

{
  void *pvVar1;
  scheduler_resource_allocation_error *this;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 local_48;
  undefined4 *local_40;
  int *local_38;
  int local_2c;
  int local_28;
  void *local_24;
  int *apiStack_20 [3];
  uint local_14;
  void *local_10;
  undefined1 *puStack_c;
  int *local_8;
  
  local_8 = (int *)0xffffffff;
  puStack_c = &LAB_0040559d;
  local_10 = ExceptionList;
  local_14 = DAT_00408000 ^ (uint)(apiStack_20 + 7);
  ExceptionList = &local_10;
  pvVar1 = (void *)FUN_004045b0(0x10);
  local_8 = (int *)0x0;
  if (pvVar1 == (void *)0x0) {
    local_38 = (int *)0x0;
  }
  else {
    local_38 = CancellationTokenRegistration_TaskProc(pvVar1,10,param_1 + 2,3);
  }
  local_8 = (int *)0xffffffff;
  apiStack_20[0] = local_38;
  pvVar1 = (void *)FUN_004045b0(0x14);
  local_8 = (int *)0x1;
  if (pvVar1 == (void *)0x0) {
    local_40 = (undefined4 *)0x0;
  }
  else {
    local_40 = FUN_00402f70(pvVar1,0xb,param_1 + 1);
  }
  local_8 = (int *)0xffffffff;
  apiStack_20[1] = local_40;
  this = (scheduler_resource_allocation_error *)FUN_004045b0(0xc);
  local_8 = (int *)0x2;
  if (this == (scheduler_resource_allocation_error *)0x0) {
    local_48 = 0;
  }
  else {
    local_48 = Concurrency::scheduler_resource_allocation_error::scheduler_resource_allocation_error
                         (this,(char *)0xc,param_1);
  }
  local_8 = (int *)0xffffffff;
  apiStack_20[2] = (int *)local_48;
  local_28 = 0;
  for (local_24 = (void *)0x0; (int)local_24 < 3; local_24 = (void *)((int)local_24 + 1)) {
    iVar2 = (**(code **)(*apiStack_20[(int)local_24] + 4))();
    iVar3 = (**(code **)(*apiStack_20[(int)local_24] + 8))();
    iVar4 = FUN_004011b0(local_24,apiStack_20[(int)local_24]);
    local_28 = iVar4 + local_28 + iVar2 + iVar3;
  }
  iVar2 = FUN_00401240(apiStack_20[1]);
  FUN_00404000(apiStack_20[0],param_1);
  iVar3 = (**(code **)(*apiStack_20[0] + 4))();
  iVar4 = FUN_00404090();
  for (local_2c = 0; local_2c < 3; local_2c = local_2c + 1) {
    if (apiStack_20[local_2c] != (int *)0x0) {
      (**(code **)*apiStack_20[local_2c])(1);
    }
  }
  iVar5 = FUN_00404090();
  ExceptionList = local_10;
  return iVar5 + iVar4 + iVar2 + local_28 + iVar3;
}

