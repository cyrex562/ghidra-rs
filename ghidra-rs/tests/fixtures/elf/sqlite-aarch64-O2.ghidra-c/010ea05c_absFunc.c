
void absFunc(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  double dVar2;
  undefined2 uVar3;
  double *pdVar4;
  double dVar5;
  
  pdVar4 = (double *)*param_3;
  uVar1 = *(ushort *)(pdVar4 + 1);
  if (sqlite3_value_type_aType[(ulong)uVar1 & 0x3f] == '\x05') {
    pdVar4 = (double *)*param_1;
    if (((ulong)pdVar4[1] & 0x2400) != 0) {
      vdbeMemClearExternAndSetNull();
      return;
    }
    uVar3 = 1;
    goto LAB_010ea228;
  }
  if (sqlite3_value_type_aType[(ulong)uVar1 & 0x3f] != '\x01') {
    if ((uVar1 >> 3 & 1) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          dVar2 = 0.0;
        }
        else {
          dVar2 = (double)memRealValue(pdVar4);
        }
      }
      else {
        dVar2 = (double)(long)*pdVar4;
      }
    }
    else {
      dVar2 = *pdVar4;
    }
    pdVar4 = (double *)*param_1;
    dVar5 = -dVar2;
    if (0.0 <= dVar2) {
      dVar5 = dVar2;
    }
    if (((ulong)pdVar4[1] & 0x2400) == 0) {
      *(undefined2 *)(pdVar4 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(pdVar4);
    }
    if (NAN(dVar5)) {
      return;
    }
    *pdVar4 = dVar5;
    *(undefined2 *)(pdVar4 + 1) = 8;
    return;
  }
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 >> 3 & 1) != 0) {
      dVar2 = (double)doubleToInt64(*pdVar4);
      goto joined_r0x010ea188;
    }
    if (((uVar1 & 0x12) != 0) && (pdVar4[2] != 0.0)) {
      dVar2 = (double)memIntValue(pdVar4);
      goto joined_r0x010ea188;
    }
    dVar2 = 0.0;
  }
  else {
    dVar2 = *pdVar4;
joined_r0x010ea188:
    if ((long)dVar2 < 0) {
      if (dVar2 == -0.0) {
        *(undefined4 *)((long)param_1 + 0x24) = 1;
        sqlite3VdbeMemSetStr(*param_1,"integer overflow",0xffffffffffffffff,1,0xffffffffffffffff);
        return;
      }
      dVar2 = (double)-(long)dVar2;
    }
  }
  pdVar4 = (double *)*param_1;
  if (((ulong)pdVar4[1] & 0x2400) != 0) {
    vdbeReleaseAndSetInt64();
    return;
  }
  uVar3 = 4;
  *pdVar4 = dVar2;
LAB_010ea228:
  *(undefined2 *)(pdVar4 + 1) = uVar3;
  return;
}

