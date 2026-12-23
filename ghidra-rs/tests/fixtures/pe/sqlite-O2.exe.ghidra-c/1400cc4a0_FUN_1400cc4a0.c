
void FUN_1400cc4a0(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  double *pdVar1;
  longlong *plVar2;
  double dVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar2 = (longlong *)FUN_14000e330((longlong)param_1,0x18);
  }
  else {
    plVar2 = *(longlong **)(param_1[2] + 0x10);
  }
  if (plVar2 == (longlong *)0x0) {
    return;
  }
  if (*plVar2 != 0) goto LAB_1400cc56a;
  pdVar1 = (double *)*param_3;
  dVar3 = pdVar1[1];
  if (((ulonglong)dVar3 & 0x24) == 0) {
    if (((ulonglong)dVar3 & 8) != 0) {
      dVar3 = (double)FUN_140034140(*pdVar1);
      goto LAB_1400cc528;
    }
    if ((((ulonglong)dVar3 & 0x12) != 0) && (pdVar1[2] != 0.0)) {
      dVar3 = (double)FUN_140034180((longlong)pdVar1);
      goto LAB_1400cc528;
    }
    plVar2[1] = 0;
  }
  else {
    dVar3 = *pdVar1;
LAB_1400cc528:
    plVar2[1] = (longlong)dVar3;
    if (0 < (longlong)dVar3) goto LAB_1400cc56a;
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 1;
  FUN_14000d980((longlong *)*param_1,(undefined8 *)"argument of ntile must be a positive integer",-1
                ,'\x01',(undefined *)0xffffffffffffffff);
LAB_1400cc56a:
  *plVar2 = *plVar2 + 1;
  return;
}

