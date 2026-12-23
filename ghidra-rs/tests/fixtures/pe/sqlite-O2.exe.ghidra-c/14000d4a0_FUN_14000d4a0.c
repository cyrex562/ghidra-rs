
longlong * FUN_14000d4a0(longlong *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  ushort uVar1;
  longlong lVar2;
  undefined8 uVar3;
  longlong *plVar4;
  
  if (((param_1 != (longlong *)0x0) &&
      (uVar3 = FUN_1400020d0(param_1,param_2,param_3,param_4), (int)uVar3 == 0)) &&
     (plVar4 = (longlong *)FUN_140002c10(0x38), plVar4 != (longlong *)0x0)) {
    plVar4[4] = 0;
    plVar4[5] = 0;
    plVar4[2] = 0;
    plVar4[3] = 0;
    *plVar4 = 0;
    plVar4[1] = 0;
    plVar4[6] = 0;
    lVar2 = param_1[1];
    *plVar4 = *param_1;
    plVar4[1] = lVar2;
    plVar4[2] = param_1[2];
    uVar1 = *(ushort *)(plVar4 + 1);
    *(ushort *)(plVar4 + 1) = uVar1 & 0xfbff;
    plVar4[5] = 0;
    if ((uVar1 & 0x12) == 0) {
      return plVar4;
    }
    *(ushort *)(plVar4 + 1) = uVar1 & 0xe3ff | 0x1000;
    uVar3 = FUN_14000d550(plVar4);
    if ((int)uVar3 == 0) {
      return plVar4;
    }
    FUN_14000d600(plVar4);
  }
  return (longlong *)0x0;
}

