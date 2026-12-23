
void FUN_14003fa30(double *param_1)

{
  double dVar1;
  ushort uVar2;
  
  uVar2 = *(ushort *)(param_1 + 1);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 & 8) == 0) {
      if (((uVar2 & 0x12) == 0) || (param_1[2] == 0.0)) {
        dVar1 = 0.0;
      }
      else {
        dVar1 = (double)FUN_140034180((longlong)param_1);
        uVar2 = *(ushort *)(param_1 + 1);
      }
    }
    else {
      dVar1 = (double)FUN_140034140(*param_1);
    }
  }
  else {
    dVar1 = *param_1;
  }
  *param_1 = dVar1;
  *(ushort *)(param_1 + 1) = uVar2 & 0x3e40 | 4;
  return;
}

