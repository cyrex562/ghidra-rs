
undefined4 * __thiscall FUN_00402d10(void *this,char *param_1)

{
  undefined4 uVar1;
  uint uVar2;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_0040577d;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  _Compressed_pair<><>(this);
  local_8 = 0;
  uVar1 = FUN_00404070(param_1);
  uVar2 = FUN_004021d0(uVar1);
  FUN_00402050(this,param_1,uVar2);
  ExceptionList = local_10;
  return this;
}

