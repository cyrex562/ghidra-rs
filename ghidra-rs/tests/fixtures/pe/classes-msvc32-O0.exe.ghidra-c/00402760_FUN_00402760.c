
basic_string<char,std::char_traits<char>,std::allocator<char>_> * __thiscall
FUN_00402760(void *this,uint param_1,undefined4 param_2,void *param_3,size_t param_4)

{
  void *pvVar1;
  uint uVar2;
  allocator<char> *paVar3;
  void *pvVar4;
  void *pvVar5;
  size_t sVar6;
  uint local_1c;
  uint local_18;
  undefined4 local_14;
  size_t local_10;
  basic_string<char,std::char_traits<char>,std::allocator<char>_> *local_c;
  undefined4 *local_8;
  
  local_10 = *(size_t *)((int)this + 0x10);
  local_c = this;
  local_8 = this;
  uVar2 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size(this);
  if (uVar2 - local_10 < param_1) {
    FUN_00403df0();
  }
  local_18 = local_10 + param_1;
  uVar2 = local_8[5];
  local_1c = FUN_00403820(local_c,local_18);
  paVar3 = (allocator<char> *)FUN_00403a50(local_c);
  local_14 = FUN_00401f10(paVar3,&local_1c);
  FUN_00403390();
  local_8[4] = local_18;
  local_8[5] = local_1c;
  pvVar4 = (void *)FUN_004021d0(local_14);
  if (uVar2 < 0x10) {
    FUN_00403530(pvVar4,local_8,local_10,param_3,param_4);
    _Construct_in_place<>(local_8,&local_14);
  }
  else {
    pvVar1 = (void *)*local_8;
    sVar6 = local_10;
    pvVar5 = (void *)FUN_004021d0(pvVar1);
    FUN_00403530(pvVar4,pvVar5,sVar6,param_3,param_4);
    FUN_00403a30(paVar3,pvVar1,uVar2);
    *local_8 = local_14;
  }
  return local_c;
}

