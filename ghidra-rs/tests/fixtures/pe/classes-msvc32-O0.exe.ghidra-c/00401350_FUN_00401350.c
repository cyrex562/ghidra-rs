
int __cdecl FUN_00401350(int param_1)

{
  uint uVar1;
  void *this;
  int iVar2;
  int iVar3;
  char *_Str;
  size_t sVar4;
  int iVar5;
  int *local_28;
  int *local_24;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_0040554e;
  local_10 = ExceptionList;
  uVar1 = DAT_00408000 ^ (int)register0x00000010 - 4U;
  ExceptionList = &local_10;
  this = (void *)FUN_004045b0(0x18);
  local_8 = 0;
  if (this == (void *)0x0) {
    local_24 = (int *)0x0;
  }
  else {
    local_24 = FUN_00402fb0(this,"gadget",param_1);
  }
  local_8 = 0xffffffff;
  if (local_24 == (int *)0x0) {
    local_28 = (int *)0x0;
  }
  else {
    local_28 = local_24 + 2;
  }
  iVar2 = (**(code **)(*local_28 + 4))(2,uVar1);
  iVar3 = (**(code **)(*local_28 + 4))(3);
  _Str = (char *)(**(code **)(*local_24 + 4))();
  sVar4 = strlen(_Str);
  iVar5 = FUN_00404470((int)local_24);
  if (local_28 != (int *)0x0) {
    (**(code **)*local_28)(1);
  }
  ExceptionList = local_10;
  return iVar2 + iVar3 + sVar4 + iVar5;
}

