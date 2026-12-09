
undefined1 * __thiscall
FUN_00401dc0(void *this,undefined4 param_1,undefined4 param_2,undefined4 param_3)

{
  void *pvVar1;
  void *pvVar2;
  uint uVar3;
  undefined1 local_11;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_004056cd;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  FID_conflict__Compressed_pair<std::allocator<char>,std::_String_val<std::_Simple_types<char>_>,1><std::allocator<char>_>
            (this,local_11,param_3);
  local_8 = 0;
  FUN_00401e80();
  pvVar1 = (void *)FUN_004025b0(&param_1);
  pvVar2 = (void *)FUN_004025b0(&param_2);
  if (pvVar1 == pvVar2) {
    FUN_004039c0(this);
  }
  else {
    uVar3 = FUN_004021d0((int)pvVar2 - (int)pvVar1);
    FUN_00402050(this,pvVar1,uVar3);
  }
  ExceptionList = local_10;
  return this;
}

