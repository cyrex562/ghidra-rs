
int FUN_140001e80(int param_1)

{
  undefined1 auStack_38 [32];
  int local_18;
  
  local_18 = __intrinsic_setjmp(&DAT_1400071a0,auStack_38);
  if (local_18 == 0) {
    FUN_140001e40(param_1);
    local_18 = -1;
  }
  return local_18;
}

