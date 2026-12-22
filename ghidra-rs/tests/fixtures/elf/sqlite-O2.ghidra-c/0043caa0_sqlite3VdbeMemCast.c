
undefined8 sqlite3VdbeMemCast(double *param_1,byte param_2,char param_3)

{
  ushort uVar1;
  undefined8 uVar2;
  double dVar3;
  
  uVar1 = *(ushort *)(param_1 + 1);
  if ((uVar1 & 1) != 0) {
    return 0;
  }
  if (param_2 == 0x44) {
    dVar3 = (double)sqlite3VdbeIntValue();
    *param_1 = dVar3;
    *(ushort *)(param_1 + 1) = uVar1 & 0x3e40 | 4;
    return 0;
  }
  if (param_2 < 0x45) {
    if (param_2 == 0x41) {
      if ((uVar1 & 0x10) != 0) {
        *(ushort *)(param_1 + 1) = uVar1 & 0x3e50;
        return 0;
      }
      applyAffinity(param_1,0x42,param_3);
      if ((*(ushort *)(param_1 + 1) & 2) == 0) {
        return 0;
      }
      *(ushort *)(param_1 + 1) = *(ushort *)(param_1 + 1) & 0x3e40 | 0x10;
      return 0;
    }
    if (param_2 == 0x43) {
      sqlite3VdbeMemNumerify_isra_0();
      return 0;
    }
  }
  else if (param_2 == 0x45) {
    if ((uVar1 & 8) == 0) {
      if ((uVar1 & 0x24) == 0) {
        dVar3 = 0.0;
        if ((uVar1 & 0x12) != 0) {
          dVar3 = (double)memRealValue_isra_0(*(undefined1 *)((long)param_1 + 10),
                                              *(undefined4 *)((long)param_1 + 0xc),param_1[2]);
        }
      }
      else {
        dVar3 = (double)(long)*param_1;
      }
    }
    else {
      dVar3 = *param_1;
    }
    *param_1 = dVar3;
    *(ushort *)(param_1 + 1) = uVar1 & 0x3e40 | 8;
    return 0;
  }
  *(ushort *)(param_1 + 1) = uVar1 >> 3 & 2 | uVar1;
  applyAffinity(param_1,0x42);
  uVar1 = *(ushort *)(param_1 + 1);
  *(ushort *)(param_1 + 1) = uVar1 & 0xbfc3;
  if (((uVar1 & 2) == 0) || (param_3 == *(char *)((long)param_1 + 10))) {
    return 0;
  }
  uVar2 = sqlite3VdbeMemTranslate(param_1,param_3);
  return uVar2;
}

