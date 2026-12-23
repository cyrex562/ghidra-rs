
void FUN_1400c6960(undefined8 *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  double *pdVar1;
  double dVar2;
  undefined8 *puVar3;
  double dVar4;
  
  pdVar1 = (double *)*param_3;
  dVar2 = pdVar1[1];
  if (((ulonglong)dVar2 & 0x24) == 0) {
    if (((ulonglong)dVar2 & 8) == 0) {
      if ((((ulonglong)dVar2 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
        dVar2 = 0.0;
      }
      else {
        dVar2 = (double)FUN_140034180((longlong)pdVar1);
      }
    }
    else {
      dVar2 = (double)FUN_140034140(*pdVar1);
    }
  }
  else {
    dVar2 = *pdVar1;
  }
  dVar4 = 4.94065645841247e-324;
  if (1 < (longlong)dVar2) {
    dVar4 = dVar2;
  }
  puVar3 = (undefined8 *)FUN_1400c8710(param_1,(longlong)dVar4);
  if (puVar3 != (undefined8 *)0x0) {
    FUN_140006080((ulonglong)dVar4 & 0xffffffff,(longlong)puVar3,param_3,param_4);
    FUN_14000d700(param_1,puVar3,SUB84(dVar4,0),'\0',FUN_140002d50);
  }
  return;
}

