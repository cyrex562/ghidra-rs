
basic_string<char,std::char_traits<char>,std::allocator<char>_> *
FUN_140001f50(basic_string<char,std::char_traits<char>,std::allocator<char>_> *param_1,
             undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  void *pvVar1;
  void *pvVar2;
  ulonglong uVar3;
  undefined8 local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  byte local_28;
  
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  FUN_140001f10(param_1,(ulonglong)local_28,param_4);
  FUN_140002000();
  pvVar1 = (void *)FUN_140002a00(&local_res10);
  pvVar2 = (void *)FUN_140002a00(&local_res18);
  if (pvVar1 == pvVar2) {
    FUN_140004350(param_1);
  }
  else {
    uVar3 = FUN_1400024d0((longlong)pvVar2 - (longlong)pvVar1);
    FUN_1400022a0(param_1,pvVar1,uVar3);
  }
  return param_1;
}

