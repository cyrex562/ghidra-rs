
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void * __cdecl FUN_00401a20(void *param_1,uint param_2)

{
  undefined4 *puVar1;
  undefined4 local_44 [6];
  undefined4 local_2c [6];
  uint local_14;
  void *local_10;
  undefined1 *puStack_c;
  int local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_00405628;
  local_10 = ExceptionList;
  local_14 = DAT_00408000 ^ (uint)(local_2c + 10);
  ExceptionList = &local_10;
  FUN_00402d10(local_2c,"n=");
  local_8 = 0;
  puVar1 = FUN_00404490(local_44,param_2);
  local_8._0_1_ = 1;
  FUN_00403580(local_2c,puVar1);
  local_8 = (uint)local_8._1_3_ << 8;
  FUN_00403240(local_44);
  FUN_00402cb0(param_1,(undefined1 *)local_2c);
  local_8 = 0xffffffff;
  FUN_00403240(local_2c);
  ExceptionList = local_10;
  return param_1;
}

