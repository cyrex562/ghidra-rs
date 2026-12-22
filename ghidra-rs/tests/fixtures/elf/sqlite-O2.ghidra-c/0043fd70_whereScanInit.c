
undefined8
whereScanInit(undefined8 *param_1,undefined8 param_2,uint param_3,int param_4,undefined4 param_5,
             long param_6)

{
  undefined8 uVar1;
  short sVar2;
  long lVar3;
  undefined8 uVar4;
  
  *(undefined1 *)(param_1 + 4) = 0;
  *(undefined4 *)((long)param_1 + 0x24) = param_5;
  *param_1 = param_2;
  param_1[1] = param_2;
  *(undefined1 (*) [16])(param_1 + 2) = (undefined1  [16])0x0;
  *(undefined2 *)((long)param_1 + 0x21) = 0x101;
  param_1[5] = (ulong)param_3 << 0x20;
  if (param_6 == 0) {
    if (param_4 == -2) {
      return 0;
    }
  }
  else {
    lVar3 = (long)param_4;
    sVar2 = *(short *)(*(long *)(param_6 + 8) + lVar3 * 2);
    param_4 = (int)sVar2;
    if (sVar2 == -2) {
      uVar4 = *(undefined8 *)(*(long *)(param_6 + 0x40) + lVar3 * 8);
      uVar1 = *(undefined8 *)(*(long *)(param_6 + 0x50) + lVar3 * 0x18 + 8);
      *(undefined2 *)(param_1 + 0xb) = 0xfffe;
      param_1[2] = uVar4;
      param_1[3] = uVar1;
      uVar4 = whereScanInitIndexExpr_constprop_0();
      return uVar4;
    }
    if (sVar2 == *(short *)(*(long *)(param_6 + 0x18) + 0x34)) {
      *(undefined2 *)(param_1 + 0xb) = 0xffff;
      uVar4 = whereScanNext();
      return uVar4;
    }
    if (-1 < param_4) {
      *(undefined1 *)(param_1 + 4) =
           *(undefined1 *)((long)sVar2 * 0x10 + *(long *)(*(long *)(param_6 + 0x18) + 8) + 9);
      param_1[2] = *(undefined8 *)(*(long *)(param_6 + 0x40) + lVar3 * 8);
    }
  }
  *(short *)(param_1 + 0xb) = (short)param_4;
  uVar4 = whereScanNext();
  return uVar4;
}

