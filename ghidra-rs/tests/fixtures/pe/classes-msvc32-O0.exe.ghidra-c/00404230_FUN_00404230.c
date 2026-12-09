
undefined4 __fastcall FUN_00404230(int *param_1)

{
  int iVar1;
  undefined4 local_10;
  
  if (param_1[2] < 1) {
    local_10 = 0;
  }
  else {
    iVar1 = param_1[2];
    param_1[2] = iVar1 + -1;
    local_10 = *(undefined4 *)(*param_1 + (iVar1 + -1) * 4);
  }
  return local_10;
}

