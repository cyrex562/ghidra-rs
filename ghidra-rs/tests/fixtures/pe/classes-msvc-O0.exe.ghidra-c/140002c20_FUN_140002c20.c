
basic_string<char,std::char_traits<char>,std::allocator<char>_> *
FUN_140002c20(basic_string<char,std::char_traits<char>,std::allocator<char>_> *param_1,
             ulonglong param_2,undefined8 param_3,void *param_4,size_t param_5)

{
  size_t sVar1;
  __uint64 _Var2;
  void *pvVar3;
  undefined8 local_48;
  __uint64 local_40;
  __uint64 local_38;
  ulonglong local_30;
  void *local_28;
  allocator<char> *local_20;
  void *local_18;
  
  sVar1 = *(size_t *)(param_1 + 0x10);
  _Var2 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size(param_1);
  if (_Var2 - sVar1 < param_2) {
    FUN_140004850();
  }
  local_40 = sVar1 + param_2;
  local_30 = *(ulonglong *)(param_1 + 0x18);
  local_38 = FUN_1400040e0(param_1,local_40);
  local_20 = (allocator<char> *)FUN_140004420(param_1);
  local_48 = FUN_1400020b0(local_20,&local_38);
  FUN_140002550();
  *(__uint64 *)(param_1 + 0x10) = local_40;
  *(__uint64 *)(param_1 + 0x18) = local_38;
  local_18 = (void *)FUN_1400024d0(local_48);
  if (local_30 < 0x10) {
    FUN_140003d30(local_18,param_1,sVar1,param_4,param_5);
    _Construct_in_place<>(param_1,&local_48);
  }
  else {
    local_28 = *(void **)param_1;
    pvVar3 = (void *)FUN_1400024d0(local_28);
    FUN_140003d30(local_18,pvVar3,sVar1,param_4,param_5);
    FUN_1400043e0(local_20,local_28,local_30);
    *(undefined8 *)param_1 = local_48;
  }
  return param_1;
}

