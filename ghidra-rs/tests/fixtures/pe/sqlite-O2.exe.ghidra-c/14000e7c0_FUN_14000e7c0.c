
double FUN_14000e7c0(undefined8 *param_1,uint param_2)

{
  longlong *plVar1;
  uint uVar2;
  double *pdVar3;
  double dVar4;
  
  pdVar3 = (double *)&DAT_1400fff00;
  if (param_1 != (undefined8 *)0x0) {
    if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
      plVar1 = (longlong *)*param_1;
      *(undefined4 *)(plVar1 + 10) = 0x19;
      FUN_140020a40(plVar1,0x19);
    }
    else {
      pdVar3 = (double *)(param_1[0x15] + (ulonglong)param_2 * 0x38);
    }
  }
  dVar4 = pdVar3[1];
  if (((ulonglong)dVar4 & 8) == 0) {
    if (((ulonglong)dVar4 & 0x24) == 0) {
      if (((ulonglong)dVar4 & 0x12) == 0) {
        dVar4 = 0.0;
      }
      else {
        dVar4 = FUN_140033c00((longlong)pdVar3);
      }
    }
    else {
      dVar4 = (double)(longlong)*pdVar3;
    }
  }
  else {
    dVar4 = *pdVar3;
  }
  if (param_1 != (undefined8 *)0x0) {
    if ((*(uint *)(param_1 + 7) != 0) || (uVar2 = 0, *(char *)((longlong)*param_1 + 99) != '\0')) {
      uVar2 = FUN_1400303b0((longlong *)*param_1,*(uint *)(param_1 + 7));
    }
    *(uint *)(param_1 + 7) = uVar2;
  }
  return dVar4;
}

