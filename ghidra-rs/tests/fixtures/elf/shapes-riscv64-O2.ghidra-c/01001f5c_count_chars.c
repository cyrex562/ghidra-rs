
long count_chars(byte *param_1,ulong param_2)

{
  long lVar1;
  ulong uVar2;
  
  gp = &__global_pointer_;
  if ((ulong)*param_1 == 0) {
    return 0;
  }
  lVar1 = 0;
  uVar2 = (ulong)*param_1;
  do {
    param_1 = param_1 + 1;
    lVar1 = (long)(int)((int)lVar1 + (uint)(uVar2 == param_2));
    uVar2 = (ulong)*param_1;
  } while ((ulong)*param_1 != 0);
  return lVar1;
}

