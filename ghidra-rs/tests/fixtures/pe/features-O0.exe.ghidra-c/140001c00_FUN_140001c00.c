
int FUN_140001c00(int param_1)

{
  undefined1 local_38 [36];
  int local_14;
  int local_10;
  int local_c;
  
  local_10 = param_1;
  local_14 = __intrinsic_setjmp(&DAT_140038070,local_38);
  if (local_14 == 0) {
    FUN_140001bc0(local_10);
    local_c = -1;
  }
  else {
    local_c = local_14;
  }
  return local_c;
}

