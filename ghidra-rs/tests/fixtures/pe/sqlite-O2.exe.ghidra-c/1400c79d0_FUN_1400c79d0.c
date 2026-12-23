
void FUN_1400c79d0(longlong param_1,undefined8 param_2,undefined8 *param_3)

{
  double *pdVar1;
  double dVar2;
  undefined1 uVar3;
  int iVar4;
  double *pdVar5;
  undefined7 extraout_var;
  double dVar6;
  
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    pdVar5 = (double *)FUN_14000e330(param_1,0x20);
  }
  else {
    pdVar5 = *(double **)(*(longlong *)(param_1 + 0x10) + 0x10);
  }
  uVar3 = FUN_1400101f0((double *)*param_3);
  iVar4 = (int)CONCAT71(extraout_var,uVar3);
  if (iVar4 == 5 || pdVar5 == (double *)0x0) {
    return;
  }
  pdVar5[2] = (double)((longlong)pdVar5[2] + 1);
  pdVar1 = (double *)*param_3;
  dVar6 = pdVar1[1];
  if (iVar4 != 1) {
    if (((ulonglong)dVar6 & 8) == 0) {
      if (((ulonglong)dVar6 & 0x24) == 0) {
        if (((ulonglong)dVar6 & 0x12) == 0) {
          dVar6 = 0.0;
        }
        else {
          dVar6 = FUN_140033c00((longlong)pdVar1);
        }
      }
      else {
        dVar6 = (double)(longlong)*pdVar1;
      }
    }
    else {
      dVar6 = *pdVar1;
    }
    *pdVar5 = dVar6 + *pdVar5;
    *(undefined1 *)((longlong)pdVar5 + 0x19) = 1;
    return;
  }
  if (((ulonglong)dVar6 & 0x24) == 0) {
    if (((ulonglong)dVar6 & 8) == 0) {
      if ((((ulonglong)dVar6 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
        dVar6 = 0.0;
      }
      else {
        dVar6 = (double)FUN_140034180((longlong)pdVar1);
      }
    }
    else {
      dVar6 = (double)FUN_140034140(*pdVar1);
    }
  }
  else {
    dVar6 = *pdVar1;
  }
  *pdVar5 = (double)(longlong)dVar6 + *pdVar5;
  if (*(char *)(pdVar5 + 3) != '\0' || *(char *)((longlong)pdVar5 + 0x19) != '\0') {
    return;
  }
  dVar2 = pdVar5[1];
  if ((longlong)dVar6 < 0) {
    if ((-1 < (longlong)dVar2) || (-0x7fffffffffffffff - (longlong)dVar2 <= (longlong)dVar6 + 1))
    goto LAB_1400c7af9;
  }
  else if ((longlong)dVar2 < 1 ||
           (ulonglong)dVar6 <= (ulonglong)(0x7fffffffffffffff - (longlong)dVar2)) {
LAB_1400c7af9:
    pdVar5[1] = (double)((longlong)dVar2 + (longlong)dVar6);
    return;
  }
  *(undefined2 *)(pdVar5 + 3) = 0x101;
  return;
}

