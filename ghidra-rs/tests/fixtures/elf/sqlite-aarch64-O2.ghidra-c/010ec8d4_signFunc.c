
void signFunc(undefined8 *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  int iVar2;
  double *pdVar3;
  ulong *puVar4;
  ulong uVar5;
  double dVar6;
  
  iVar2 = sqlite3_value_numeric_type(*param_3);
  if (0xfffffffd < iVar2 - 3U) {
    pdVar3 = (double *)*param_3;
    uVar1 = *(ushort *)(pdVar3 + 1);
    if ((uVar1 >> 3 & 1) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          dVar6 = 0.0;
        }
        else {
          dVar6 = (double)memRealValue();
        }
      }
      else {
        dVar6 = (double)(long)*pdVar3;
      }
    }
    else {
      dVar6 = *pdVar3;
    }
    puVar4 = (ulong *)*param_1;
    uVar5 = (ulong)(0.0 < dVar6);
    if (dVar6 < 0.0) {
      uVar5 = 0xffffffffffffffff;
    }
    if ((puVar4[1] & 0x2400) != 0) {
      vdbeReleaseAndSetInt64();
      return;
    }
    *puVar4 = uVar5;
    *(undefined2 *)(puVar4 + 1) = 4;
  }
  return;
}

