
undefined8 sqlite3VdbeMemCast(double *param_1,byte param_2,uint param_3)

{
  undefined8 uVar1;
  ushort uVar2;
  uint uVar3;
  double dVar4;
  
  uVar2 = *(ushort *)(param_1 + 1);
  uVar3 = (uint)uVar2;
  if ((uVar2 & 1) != 0) {
    return 0;
  }
  if (param_2 < 0x44) {
    if (param_2 != 0x41) {
      if (param_2 == 0x43) {
        sqlite3VdbeMemNumerify();
        return 0;
      }
LAB_0106d600:
      uVar3 = uVar2 >> 3 & 2 | (uint)uVar2;
      *(short *)(param_1 + 1) = (short)uVar3;
      if (((uVar2 >> 3 & 2) == 0 && (uVar2 & 2) == 0) && ((uVar2 & 0x2c) != 0)) {
        sqlite3VdbeMemStringify(param_1,param_3,1);
        uVar3 = (uint)*(ushort *)(param_1 + 1);
      }
      *(ushort *)(param_1 + 1) = (ushort)uVar3 & 0xbfc3;
      if (((uVar3 >> 1 & 1) == 0) || ((uint)*(byte *)((long)param_1 + 10) == (param_3 & 0xff))) {
        return 0;
      }
      uVar1 = sqlite3VdbeMemTranslate(param_1,param_3);
      return uVar1;
    }
    if ((uVar2 >> 4 & 1) == 0) {
      if (((uVar2 >> 1 & 1) == 0) && ((uVar2 & 0x2c) != 0)) {
        sqlite3VdbeMemStringify(param_1,param_3,1);
        uVar3 = (uint)*(ushort *)(param_1 + 1);
      }
      *(ushort *)(param_1 + 1) = (ushort)uVar3 & 0xffd3;
      if ((uVar3 >> 1 & 1) == 0) {
        return 0;
      }
      uVar2 = (ushort)uVar3 & 0x3e40 | 0x10;
    }
    else {
      uVar2 = uVar2 & 0x3e50;
    }
  }
  else if (param_2 == 0x44) {
    if ((uVar2 & 0x24) == 0) {
      if ((uVar2 >> 3 & 1) == 0) {
        if ((uVar2 & 0x12) == 0) {
          dVar4 = 0.0;
        }
        else {
          dVar4 = 0.0;
          if (param_1[2] != 0.0) {
            dVar4 = (double)memIntValue();
            uVar2 = *(ushort *)(param_1 + 1);
          }
        }
      }
      else {
        dVar4 = (double)doubleToInt64(*param_1);
      }
    }
    else {
      dVar4 = *param_1;
    }
    *param_1 = dVar4;
    uVar2 = uVar2 & 0x3e40 | 4;
  }
  else {
    if (param_2 != 0x45) goto LAB_0106d600;
    if ((uVar2 >> 3 & 1) == 0) {
      if ((uVar2 & 0x24) == 0) {
        if ((uVar2 & 0x12) == 0) {
          dVar4 = 0.0;
        }
        else {
          dVar4 = (double)memRealValue();
          uVar2 = *(ushort *)(param_1 + 1);
        }
      }
      else {
        dVar4 = (double)(long)*param_1;
      }
    }
    else {
      dVar4 = *param_1;
    }
    *param_1 = dVar4;
    uVar2 = uVar2 & 0x3e40 | 8;
  }
  *(ushort *)(param_1 + 1) = uVar2;
  return 0;
}

