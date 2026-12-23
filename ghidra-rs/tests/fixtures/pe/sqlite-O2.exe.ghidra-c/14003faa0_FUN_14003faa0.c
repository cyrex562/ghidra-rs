
void FUN_14003faa0(double *param_1,char param_2,char param_3)

{
  double dVar1;
  ushort uVar2;
  double dVar3;
  
  if (param_2 < 'C') {
    if (param_2 == 'B') {
      uVar2 = *(ushort *)(param_1 + 1);
      if ((uVar2 & 0x2c) != 0 && (char)((uVar2 & 2) >> 1) == '\0') {
        FUN_140033360((ulonglong *)param_1,param_3,'\x01');
        uVar2 = *(ushort *)(param_1 + 1);
      }
      *(ushort *)(param_1 + 1) = uVar2 & 0xffd3;
    }
  }
  else {
    uVar2 = *(ushort *)(param_1 + 1);
    if ((uVar2 & 4) == 0) {
      if ((uVar2 & 8) == 0) {
        if ((uVar2 & 2) != 0) {
          FUN_140010300(param_1,1);
          return;
        }
      }
      else {
        dVar1 = *param_1;
        dVar3 = (double)FUN_140034140(dVar1);
        if ((longlong)dVar3 + 0x7fffffffffffffffU < 0xfffffffffffffffe &&
            (double)(longlong)dVar3 == dVar1) {
          *param_1 = dVar3;
          *(ushort *)(param_1 + 1) = uVar2 & 0x3e40 | 4;
        }
      }
    }
  }
  return;
}

