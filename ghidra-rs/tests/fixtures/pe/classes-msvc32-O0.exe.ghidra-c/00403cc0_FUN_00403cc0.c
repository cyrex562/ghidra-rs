
void __fastcall FUN_00403cc0(int *param_1)

{
  FUN_00403a50(param_1);
  FUN_00403390();
  if (*param_1 != 0) {
    FUN_00401e80();
    FUN_00403fe0((void *)*param_1,param_1[2] - *param_1 >> 2);
    *param_1 = 0;
    param_1[1] = 0;
    param_1[2] = 0;
  }
  return;
}

