
void absFunc(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  long *plVar2;
  double *pdVar3;
  long lVar4;
  double dVar5;
  
  pdVar3 = (double *)*param_3;
  uVar1 = *(ushort *)(pdVar3 + 1);
  if (aType_70[uVar1 & 0x3f] == '\x01') {
    lVar4 = sqlite3VdbeIntValue();
    plVar2 = (long *)*param_1;
    if (lVar4 < 0) {
      if (lVar4 == -0x8000000000000000) {
        *(undefined4 *)((long)param_1 + 0x24) = 1;
        sqlite3VdbeMemSetStr(plVar2,"integer overflow",0xffffffffffffffff,1,0xffffffffffffffff);
        return;
      }
      lVar4 = -lVar4;
    }
    if ((*(byte *)((long)plVar2 + 9) & 0x24) == 0) {
      *plVar2 = lVar4;
      *(undefined2 *)(plVar2 + 1) = 4;
      return;
    }
    vdbeReleaseAndSetInt64();
    return;
  }
  if (aType_70[uVar1 & 0x3f] == '\x05') {
    if ((*(byte *)(*param_1 + 9) & 0x24) != 0) {
      vdbeMemClearExternAndSetNull();
      return;
    }
    *(undefined2 *)(*param_1 + 8) = 1;
  }
  else {
    if ((uVar1 & 8) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          pdVar3 = (double *)*param_1;
          if ((*(byte *)((long)pdVar3 + 9) & 0x24) == 0) {
            *(undefined2 *)(pdVar3 + 1) = 1;
          }
          else {
            vdbeMemClearExternAndSetNull(pdVar3);
          }
          dVar5 = 0.0;
          goto LAB_0041c462;
        }
        dVar5 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar3 + 10),
                                            *(undefined4 *)((long)pdVar3 + 0xc),pdVar3[2]);
      }
      else {
        dVar5 = (double)(long)*pdVar3;
      }
    }
    else {
      dVar5 = *pdVar3;
    }
    if (dVar5 < 0.0) {
      dVar5 = -dVar5;
    }
    pdVar3 = (double *)*param_1;
    if ((*(byte *)((long)pdVar3 + 9) & 0x24) == 0) {
      *(undefined2 *)(pdVar3 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(pdVar3);
    }
    if ((((ulong)dVar5 & 0x7ff0000000000000) != 0x7ff0000000000000) ||
       (((ulong)dVar5 & 0xfffffffffffff) == 0)) {
LAB_0041c462:
      *pdVar3 = dVar5;
      *(undefined2 *)(pdVar3 + 1) = 8;
      return;
    }
  }
  return;
}

