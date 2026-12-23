
void FUN_1400c7b20(undefined8 *param_1)

{
  double dVar1;
  double *pdVar2;
  double *pdVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    pdVar3 = (double *)FUN_14000e330((longlong)param_1,0);
  }
  else {
    pdVar3 = *(double **)(param_1[2] + 0x10);
  }
  if ((pdVar3 != (double *)0x0) && (0 < (longlong)pdVar3[2])) {
    if (*(char *)(pdVar3 + 3) == '\0') {
      if (*(char *)((longlong)pdVar3 + 0x19) == '\0') {
        pdVar2 = (double *)*param_1;
        if ((*(byte *)((longlong)pdVar2 + 9) & 0x24) != 0) {
          FUN_140034420((longlong *)pdVar2,(longlong)pdVar3[1]);
          return;
        }
        *pdVar2 = pdVar3[1];
        *(undefined2 *)(pdVar2 + 1) = 4;
      }
      else {
        dVar1 = *pdVar3;
        pdVar3 = (double *)*param_1;
        if ((*(byte *)((longlong)pdVar3 + 9) & 0x24) == 0) {
          *(undefined2 *)(pdVar3 + 1) = 1;
        }
        else {
          FUN_140032c20((longlong *)pdVar3);
        }
        if (!NAN(dVar1)) {
          *pdVar3 = dVar1;
          *(undefined2 *)(pdVar3 + 1) = 8;
        }
      }
    }
    else {
      *(undefined4 *)((longlong)param_1 + 0x24) = 1;
      FUN_14000d980((longlong *)*param_1,(undefined8 *)"integer overflow",-1,'\x01',
                    (undefined *)0xffffffffffffffff);
    }
  }
  return;
}

