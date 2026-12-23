
void FUN_14000d900(undefined8 *param_1,double param_2)

{
  double *pdVar1;
  
  pdVar1 = (double *)*param_1;
  if ((*(byte *)((longlong)pdVar1 + 9) & 0x24) == 0) {
    *(undefined2 *)(pdVar1 + 1) = 1;
  }
  else {
    FUN_140032c20((longlong *)pdVar1);
  }
  if (!NAN(param_2)) {
    *pdVar1 = param_2;
    *(undefined2 *)(pdVar1 + 1) = 8;
  }
  return;
}

