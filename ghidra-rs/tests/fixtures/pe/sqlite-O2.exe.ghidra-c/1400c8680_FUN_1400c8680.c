
void FUN_1400c8680(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  double *pdVar1;
  ulonglong *puVar2;
  undefined1 uVar3;
  undefined7 extraout_var;
  ulonglong uVar4;
  double dVar5;
  
  uVar3 = FUN_1400101f0((double *)*param_3);
  if (0xfffffffd < (int)CONCAT71(extraout_var,uVar3) - 3U) {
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
    uVar4 = 0xffffffffffffffff;
    if (0.0 <= dVar5) {
      uVar4 = (ulonglong)(0.0 < dVar5);
    }
    puVar2 = (ulonglong *)*param_1;
    if ((*(byte *)((longlong)puVar2 + 9) & 0x24) != 0) {
      FUN_140034420((longlong *)puVar2,uVar4);
      return;
    }
    *puVar2 = uVar4;
    *(undefined2 *)(puVar2 + 1) = 4;
  }
  return;
}

