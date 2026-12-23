
void FUN_1400c6ad0(undefined8 param_1,undefined8 param_2,undefined8 *param_3,undefined8 param_4)

{
  double *pdVar1;
  ulonglong *puVar2;
  longlong lVar3;
  double dVar4;
  undefined4 uVar5;
  
  pdVar1 = (double *)*param_3;
  dVar4 = pdVar1[1];
  if (((ulonglong)dVar4 & 0x24) == 0) {
    if (((ulonglong)dVar4 & 8) == 0) {
      if ((((ulonglong)dVar4 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
        uVar5 = 0;
      }
      else {
        lVar3 = FUN_140034180((longlong)pdVar1);
        uVar5 = (undefined4)lVar3;
      }
    }
    else {
      lVar3 = FUN_140034140(*pdVar1);
      uVar5 = (undefined4)lVar3;
    }
  }
  else {
    uVar5 = SUB84(*pdVar1,0);
  }
  puVar2 = (ulonglong *)param_3[1];
  if (puVar2 != (ulonglong *)0x0) {
    if (((~(uint)puVar2[1] & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
      dVar4 = (double)puVar2[2];
      goto LAB_1400c6b5e;
    }
    if (((uint)puVar2[1] & 1) == 0) {
      dVar4 = (double)FUN_140033110(puVar2,1);
      goto LAB_1400c6b5e;
    }
  }
  dVar4 = 0.0;
LAB_1400c6b5e:
  FUN_140005f90(uVar5,(undefined1 (*) [16])&DAT_1400fd3c2,dVar4,param_4);
  return;
}

