
void FUN_1400c7d80(undefined8 *param_1)

{
  double dVar1;
  double *pdVar2;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    pdVar2 = (double *)FUN_14000e330((longlong)param_1,0);
  }
  else {
    pdVar2 = *(double **)(param_1[2] + 0x10);
  }
  if ((pdVar2 != (double *)0x0) && (0 < (longlong)pdVar2[2])) {
    dVar1 = *pdVar2 / (double)(longlong)pdVar2[2];
    pdVar2 = (double *)*param_1;
    if ((*(byte *)((longlong)pdVar2 + 9) & 0x24) == 0) {
      *(undefined2 *)(pdVar2 + 1) = 1;
    }
    else {
      FUN_140032c20((longlong *)pdVar2);
    }
    if (!NAN(dVar1)) {
      *pdVar2 = dVar1;
      *(undefined2 *)(pdVar2 + 1) = 8;
    }
  }
  return;
}

