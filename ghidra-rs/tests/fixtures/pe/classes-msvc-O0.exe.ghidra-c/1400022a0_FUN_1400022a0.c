
void FUN_1400022a0(basic_string<char,std::char_traits<char>,std::allocator<char>_> *param_1,
                  void *param_2,ulonglong param_3)

{
  __uint64 _Var1;
  void *pvVar2;
  longlong lVar3;
  undefined1 local_38;
  undefined1 local_37;
  undefined1 local_36 [6];
  basic_string<char,std::char_traits<char>,std::allocator<char>_> *local_30;
  undefined1 local_28;
  undefined8 local_20;
  allocator<char> *local_18;
  __uint64 local_10 [2];
  
  local_30 = param_1;
  _Var1 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size(param_1);
  if (_Var1 < param_3) {
    FUN_140004850();
  }
  local_18 = (allocator<char> *)FUN_140004420(param_1);
  local_28 = FUN_140002960();
  FUN_140003740(&local_38);
  if (param_3 < 0x10) {
    *(ulonglong *)(local_30 + 0x10) = param_3;
    *(undefined8 *)(local_30 + 0x18) = 0xf;
    FUN_140002dd0(local_30,param_2,param_3);
    local_37 = 0;
    FUN_140004970(local_30 + param_3,&local_37);
    FUN_140002550();
  }
  else {
    _Var1 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size(param_1);
    local_10[0] = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::
                  _Calculate_growth(param_3,0xf,_Var1);
    local_20 = FUN_1400020b0(local_18,local_10);
    _Construct_in_place<>(local_30,&local_20);
    *(ulonglong *)(local_30 + 0x10) = param_3;
    *(__uint64 *)(local_30 + 0x18) = local_10[0];
    pvVar2 = (void *)FUN_1400024d0(local_20);
    FUN_140002dd0(pvVar2,param_2,param_3);
    local_36[0] = 0;
    lVar3 = FUN_1400024d0(local_20);
    FUN_140004970((undefined1 *)(lVar3 + param_3),local_36);
    FUN_140002550();
  }
  return;
}

