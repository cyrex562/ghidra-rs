
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined1 * FUN_140001b30(undefined1 *param_1,uint param_2)

{
  undefined1 auStack_88 [32];
  uint local_68;
  basic_string<char,std::char_traits<char>,std::allocator<char>_> *local_60;
  basic_string<char,std::char_traits<char>,std::allocator<char>_> *local_58;
  basic_string<char,std::char_traits<char>,std::allocator<char>_> local_50 [32];
  basic_string<char,std::char_traits<char>,std::allocator<char>_> local_30 [32];
  ulonglong local_10;
  
  local_10 = DAT_140009000 ^ (ulonglong)auStack_88;
  local_68 = 0;
  FUN_1400033a0(local_50,"n=");
  local_60 = FUN_140004fd0(local_30,param_2);
  local_58 = local_60;
  FUN_140003dc0(local_50,(undefined8 *)local_60);
  ~basic_string<>((undefined8 *)local_30);
  FUN_140003320(param_1,local_50);
  local_68 = local_68 | 1;
  ~basic_string<>((undefined8 *)local_50);
  return param_1;
}

