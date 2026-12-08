
float10 __cdecl FUN_004020c0(double param_1)

{
  int iVar1;
  double dVar2;
  
  dVar2 = 1.0;
  if (1.0 < param_1) {
    dVar2 = param_1 * 0.5;
  }
  iVar1 = 2;
  do {
    dVar2 = (param_1 / dVar2 + dVar2) * 0.5;
    dVar2 = (param_1 / dVar2 + dVar2) * 0.5;
    dVar2 = (param_1 / dVar2 + dVar2) * 0.5;
    dVar2 = (param_1 / dVar2 + dVar2) * 0.5;
    dVar2 = (param_1 / dVar2 + dVar2) * 0.5;
    dVar2 = (param_1 / dVar2 + dVar2) * 0.5;
    iVar1 = iVar1 + -1;
  } while (iVar1 != 0);
  return (float10)dVar2;
}

