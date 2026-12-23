
void FUN_14003fb80(double *param_1)

{
  ushort uVar1;
  double dVar2;
  
  uVar1 = *(ushort *)(param_1 + 1);
  if ((uVar1 & 8) == 0) {
    if ((uVar1 & 0x24) == 0) {
      if ((uVar1 & 0x12) == 0) {
        dVar2 = 0.0;
      }
      else {
        dVar2 = FUN_140033c00((longlong)param_1);
        uVar1 = *(ushort *)(param_1 + 1);
      }
    }
    else {
      dVar2 = (double)(longlong)*param_1;
    }
  }
  else {
    dVar2 = *param_1;
  }
  *param_1 = dVar2;
  *(ushort *)(param_1 + 1) = uVar1 & 0x3e40 | 8;
  return;
}

