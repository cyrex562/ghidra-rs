
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

basic_string<char,std::char_traits<char>,std::allocator<char>_> *
FUN_140002b30(basic_string<char,std::char_traits<char>,std::allocator<char>_> *param_1,uint param_2)

{
  undefined8 uVar1;
  undefined1 auStack_68 [32];
  char *local_48;
  undefined1 local_40 [4];
  uint local_3c;
  undefined4 local_38;
  char *local_30;
  undefined1 local_28 [24];
  ulonglong local_10;
  
  local_10 = DAT_140009000 ^ (ulonglong)auStack_68;
  local_38 = 0;
  local_48 = (char *)FUN_1400030d0((longlong)local_28);
  local_3c = param_2;
  local_30 = local_48;
  if ((int)param_2 < 0) {
    local_48 = FUN_140002e30(local_48,-param_2);
    local_48 = local_48 + -1;
    *local_48 = '-';
  }
  else {
    local_48 = FUN_140002e30(local_48,param_2);
  }
  uVar1 = FUN_1400024d0(local_40);
  FUN_140001f50(param_1,local_48,local_30,uVar1);
  return param_1;
}

