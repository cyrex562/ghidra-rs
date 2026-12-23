
double FUN_140009d20(undefined8 *param_1,uint param_2)

{
  longlong *plVar1;
  uint uVar2;
  double dVar3;
  double *pdVar4;
  
  pdVar4 = (double *)&DAT_1400fff00;
  if (param_1 != (undefined8 *)0x0) {
    if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
      plVar1 = (longlong *)*param_1;
      *(undefined4 *)(plVar1 + 10) = 0x19;
      FUN_140020a40(plVar1,0x19);
    }
    else {
      pdVar4 = (double *)(param_1[0x15] + (ulonglong)param_2 * 0x38);
    }
  }
  dVar3 = pdVar4[1];
  if (((ulonglong)dVar3 & 0x24) == 0) {
    if (((ulonglong)dVar3 & 8) == 0) {
      if ((((ulonglong)dVar3 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        dVar3 = 0.0;
      }
      else {
        dVar3 = (double)FUN_140034180((longlong)pdVar4);
      }
    }
    else {
      dVar3 = (double)FUN_140034140(*pdVar4);
    }
  }
  else {
    dVar3 = *pdVar4;
  }
  if (param_1 != (undefined8 *)0x0) {
    if ((*(uint *)(param_1 + 7) != 0) || (uVar2 = 0, *(char *)((longlong)*param_1 + 99) != '\0')) {
      uVar2 = FUN_1400303b0((longlong *)*param_1,*(uint *)(param_1 + 7));
    }
    *(uint *)(param_1 + 7) = uVar2;
  }
  return dVar3;
}

