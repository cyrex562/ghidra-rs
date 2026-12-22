
void applyAffinity(long *param_1,char param_2,undefined1 param_3)

{
  ushort uVar1;
  long lVar2;
  ushort extraout_DX;
  double extraout_XMM0_Qa;
  
  if (param_2 < 'C') {
    if (param_2 == 'B') {
      uVar1 = *(ushort *)(param_1 + 1);
      if (((uVar1 & 2) == 0) && ((uVar1 & 0x2c) != 0)) {
        sqlite3VdbeMemStringify(param_1,param_3,1);
        uVar1 = *(ushort *)(param_1 + 1);
      }
      *(ushort *)(param_1 + 1) = uVar1 & 0xffd3;
      return;
    }
  }
  else {
    uVar1 = *(ushort *)(param_1 + 1);
    if ((uVar1 & 4) == 0) {
      if ((uVar1 & 8) == 0) {
        if ((uVar1 & 2) != 0) {
          applyNumericAffinity(param_1,1);
          return;
        }
      }
      else {
        lVar2 = doubleToInt64(*param_1);
        if ((extraout_XMM0_Qa == (double)lVar2) &&
           (lVar2 + 0x7fffffffffffffffU < 0xfffffffffffffffe)) {
          *param_1 = lVar2;
          *(ushort *)(param_1 + 1) = extraout_DX & 0x3e40 | 4;
        }
      }
    }
  }
  return;
}

