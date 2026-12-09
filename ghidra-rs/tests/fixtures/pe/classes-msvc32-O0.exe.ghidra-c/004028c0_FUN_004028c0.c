
char * __cdecl FUN_004028c0(char *param_1,uint param_2)

{
  uint uVar1;
  char *_Dst;
  uint local_8;
  
  local_8 = param_2;
  _Dst = param_1;
  if (param_2 < 10) {
    param_1 = param_1 + -1;
    *param_1 = (char)param_2 + '0';
  }
  else {
    do {
      param_1 = _Dst;
      uVar1 = local_8 % 100;
      local_8 = local_8 / 100;
      _Dst = param_1 + -2;
      memcpy(_Dst,&DAT_00406158 + uVar1 * 2,2);
    } while (9 < local_8);
    if (local_8 != 0) {
      param_1[-3] = (char)local_8 + '0';
      _Dst = param_1 + -3;
    }
    param_1 = _Dst;
  }
  return param_1;
}

