
float10 __cdecl FUN_004024f0(int param_1,double *param_2)

{
  int iVar1;
  double dVar2;
  double local_10;
  
  dVar2 = 0.0;
  iVar1 = 0;
  local_10 = 0.0;
  if (3 < param_1) {
    do {
      iVar1 = iVar1 + 4;
      dVar2 = dVar2 + *param_2 + param_2[1] + param_2[2] + param_2[3];
      param_2 = param_2 + 4;
    } while (iVar1 < param_1 + -3);
    local_10 = dVar2;
  }
  if (iVar1 < param_1) {
    do {
      iVar1 = iVar1 + 1;
      local_10 = local_10 + *param_2;
      param_2 = param_2 + 1;
    } while (iVar1 < param_1);
  }
  return (float10)local_10;
}

