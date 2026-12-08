
char * FUN_140002e30(char *param_1,uint param_2)

{
  char *_Dst;
  uint uVar1;
  char *local_res8;
  uint local_18;
  
  _Dst = param_1;
  local_18 = param_2;
  if (param_2 < 10) {
    local_res8 = param_1 + -1;
    *local_res8 = (char)param_2 + '0';
  }
  else {
    do {
      local_res8 = _Dst;
      uVar1 = local_18 % 100;
      local_18 = local_18 / 100;
      _Dst = local_res8 + -2;
      memcpy(_Dst,&DAT_1400072a0 + (ulonglong)uVar1 * 2,2);
    } while (9 < local_18);
    if (local_18 != 0) {
      local_res8[-3] = (char)local_18 + '0';
      _Dst = local_res8 + -3;
    }
    local_res8 = _Dst;
  }
  return local_res8;
}

