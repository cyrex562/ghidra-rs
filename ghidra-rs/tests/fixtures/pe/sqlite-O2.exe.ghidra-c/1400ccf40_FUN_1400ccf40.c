
void FUN_1400ccf40(longlong *param_1,uint param_2,undefined8 *param_3)

{
  double *pdVar1;
  double dVar2;
  short sVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  bool bVar8;
  undefined7 extraout_var;
  int iVar9;
  int iVar10;
  ulonglong local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  undefined8 uStack_40;
  double local_38;
  undefined1 auStack_30 [2];
  char cStack_2e;
  char cStack_2d;
  char cStack_2c;
  undefined3 uStack_2b;
  
  bVar8 = FUN_1400cdd60(param_1,param_2,param_3,&local_58);
  uVar6 = _auStack_30;
  if ((int)CONCAT71(extraout_var,bVar8) != 0) {
    return;
  }
  if (auStack_30[0] != '\0') {
    goto LAB_1400cd0e6;
  }
  if (cStack_2e == '\0') {
    iVar9 = 2000;
    iVar4 = 1;
    iVar5 = 1;
joined_r0x0001400cd0c7:
    if (auStack_30[1] == '\0') {
      iVar10 = iVar4 + 0xc;
      if (2 < iVar4) {
        iVar10 = iVar4;
      }
      iVar9 = iVar9 - (uint)(iVar4 < 3);
      sVar3 = (short)((uint)(iVar9 * -0x147b) >> 0x10);
      local_58 = (ulonglong)
                 (((double)(int)(iVar5 + (iVar9 * 0x8ead + 0xa445afcU) / 100 +
                                 (iVar10 * 0x4ab51 + 0x4ab51) / 10000 +
                                ((iVar9 * 0x147b >> 0x15) - (iVar9 * 0x147b >> 0x1f)) +
                                (int)(short)(((sVar3 >> 3) - (sVar3 >> 0xf)) + 2)) + -1524.5) *
                 86400000.0);
      _auStack_30 = CONCAT71(stack0xffffffffffffffd1,1);
      uVar7 = _auStack_30;
      cStack_2d = SUB81(uVar6,3);
      bVar8 = cStack_2d != '\0';
      _auStack_30 = uVar7;
      if (bVar8) {
        local_58 = local_58 +
                   (longlong)(local_38 * 1000.0) +
                   (longlong)(int)uStack_40 * 60000 + (longlong)local_48._4_4_ * 3600000;
        cStack_2c = SUB81(uVar6,4);
        bVar8 = cStack_2c != '\0';
        if (bVar8) {
          local_58 = local_58 + (longlong)uStack_40._4_4_ * -60000;
          uStack_2b = SUB83(uVar6,5);
          _auStack_30 = (uint5)(ushort)SUB82(uVar7,0);
        }
      }
      goto LAB_1400cd0e6;
    }
  }
  else if (0xffffc686 < (int)uStack_50 - 10000U) {
    iVar9 = (int)uStack_50;
    iVar4 = uStack_50._4_4_;
    iVar5 = (int)local_48;
    goto joined_r0x0001400cd0c7;
  }
  local_38 = 0.0;
  local_48 = 0;
  uStack_40 = 0;
  local_58 = 0;
  uStack_50 = 0;
  _auStack_30 = 0x1000000000000;
LAB_1400cd0e6:
  dVar2 = (double)(longlong)local_58;
  pdVar1 = (double *)*param_1;
  if ((*(byte *)((longlong)pdVar1 + 9) & 0x24) != 0) {
    FUN_140032c20((longlong *)pdVar1);
  }
  *pdVar1 = dVar2 / 86400000.0;
  *(undefined2 *)(pdVar1 + 1) = 8;
  return;
}

