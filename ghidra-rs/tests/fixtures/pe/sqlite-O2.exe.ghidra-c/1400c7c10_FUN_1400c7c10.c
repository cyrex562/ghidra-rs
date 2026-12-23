
void FUN_1400c7c10(longlong param_1,undefined8 param_2,undefined8 *param_3)

{
  double *pdVar1;
  undefined1 uVar2;
  int iVar3;
  double *pdVar4;
  undefined7 extraout_var;
  double dVar5;
  
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    pdVar4 = (double *)FUN_14000e330(param_1,0x20);
  }
  else {
    pdVar4 = *(double **)(*(longlong *)(param_1 + 0x10) + 0x10);
  }
  uVar2 = FUN_1400101f0((double *)*param_3);
  iVar3 = (int)CONCAT71(extraout_var,uVar2);
  if (iVar3 != 5 && pdVar4 != (double *)0x0) {
    pdVar4[2] = (double)((longlong)pdVar4[2] + -1);
    if ((iVar3 == 1) && (*(char *)((longlong)pdVar4 + 0x19) == '\0')) {
      pdVar1 = (double *)*param_3;
      dVar5 = pdVar1[1];
      if (((ulonglong)dVar5 & 0x24) == 0) {
        if (((ulonglong)dVar5 & 8) == 0) {
          if ((((ulonglong)dVar5 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
            dVar5 = 0.0;
          }
          else {
            dVar5 = (double)FUN_140034180((longlong)pdVar1);
          }
        }
        else {
          dVar5 = (double)FUN_140034140(*pdVar1);
        }
      }
      else {
        dVar5 = *pdVar1;
      }
      *pdVar4 = *pdVar4 - (double)(longlong)dVar5;
      pdVar4[1] = (double)((longlong)pdVar4[1] - (longlong)dVar5);
    }
    else {
      pdVar1 = (double *)*param_3;
      dVar5 = pdVar1[1];
      if (((ulonglong)dVar5 & 8) == 0) {
        if (((ulonglong)dVar5 & 0x24) == 0) {
          if (((ulonglong)dVar5 & 0x12) == 0) {
            dVar5 = 0.0;
          }
          else {
            dVar5 = FUN_140033c00((longlong)pdVar1);
          }
        }
        else {
          dVar5 = (double)(longlong)*pdVar1;
        }
      }
      else {
        dVar5 = *pdVar1;
      }
      *pdVar4 = *pdVar4 - dVar5;
    }
  }
  return;
}

