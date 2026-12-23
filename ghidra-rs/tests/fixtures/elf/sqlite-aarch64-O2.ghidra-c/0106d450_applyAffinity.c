
void applyAffinity(double *param_1,byte param_2,undefined4 param_3)

{
  double dVar1;
  ushort uVar2;
  double dVar3;
  
  if (param_2 < 0x43) {
    if (param_2 == 0x42) {
      uVar2 = *(ushort *)(param_1 + 1);
      if (((uVar2 >> 1 & 1) == 0) && ((uVar2 & 0x2c) != 0)) {
        sqlite3VdbeMemStringify(param_1,param_3,1);
        uVar2 = *(ushort *)(param_1 + 1);
      }
      *(ushort *)(param_1 + 1) = uVar2 & 0xffd3;
    }
  }
  else {
    uVar2 = *(ushort *)(param_1 + 1);
    if ((uVar2 >> 2 & 1) == 0) {
      if ((uVar2 >> 3 & 1) == 0) {
        if ((uVar2 >> 1 & 1) != 0) {
          applyNumericAffinity(param_1,1);
          return;
        }
      }
      else {
        dVar3 = *param_1;
        dVar1 = (double)doubleToInt64(dVar3);
        if ((dVar3 == (double)(long)dVar1) &&
           ((long)dVar1 + 0x7fffffffffffffffU < 0xfffffffffffffffd || dVar1 == NAN)) {
          *param_1 = dVar1;
          *(ushort *)(param_1 + 1) = uVar2 & 0x3e40 | 4;
        }
      }
    }
  }
  return;
}

