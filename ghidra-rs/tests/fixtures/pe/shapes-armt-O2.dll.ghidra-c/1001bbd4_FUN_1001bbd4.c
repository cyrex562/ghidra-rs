
undefined4 FUN_1001bbd4(uint param_1,uint param_2,uint param_3,uint param_4)

{
  undefined2 extraout_r0;
  undefined2 extraout_r0_00;
  undefined2 extraout_r0_01;
  uint extraout_r0_02;
  uint extraout_r0_03;
  uint extraout_r0_04;
  uint extraout_r0_05;
  uint extraout_r0_06;
  uint extraout_r0_07;
  float extraout_r0_08;
  float extraout_r0_09;
  float extraout_r0_10;
  float extraout_r0_11;
  float extraout_r0_12;
  float extraout_r0_13;
  float extraout_r0_14;
  float extraout_r0_15;
  float extraout_r0_16;
  float extraout_r0_17;
  float extraout_r0_18;
  float extraout_r0_19;
  float extraout_r0_20;
  float extraout_r0_21;
  float extraout_r0_22;
  undefined4 *puVar1;
  undefined2 uVar2;
  undefined2 *puVar3;
  bool bVar4;
  uint uVar5;
  float fVar6;
  undefined4 local_70;
  undefined2 local_6c;
  undefined2 auStack_6a [35];
  
  uVar5 = FUN_100299e0(param_1);
  uVar5 = FUN_100299e0(uVar5);
  uVar5 = FUN_100299e0(uVar5);
  uVar5 = FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38(uVar5);
  uVar5 = FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38(uVar5);
  FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38(extraout_r0_04);
  uVar5 = FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38(uVar5);
  FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38(extraout_r0_07);
  uVar5 = FUN_10028e38(uVar5);
  FUN_100299e0(uVar5);
  if ((!NAN(extraout_r0_08)) || (FUN_100299e0((uint)extraout_r0_08), !NAN(extraout_r0_09))) {
LAB_1001bfb8:
    local_6c = extraout_r0_00;
    puVar3 = auStack_6a;
    puVar1 = (undefined4 *)&local_6c;
    uVar2 = extraout_r0;
    goto LAB_1001bfc2;
  }
  if ((param_1 & 0x7fff) == 0x7c00) {
    uVar5 = 0x3c00;
LAB_1001bd04:
    uVar5 = FUN_100299e0(uVar5);
    FUN_100299e0(uVar5);
    uVar5 = 0;
    if (!NAN(extraout_r0_11)) {
      uVar5 = param_3;
    }
    if (NAN(extraout_r0_10)) {
      param_4 = 0;
    }
    bVar4 = true;
    fVar6 = extraout_r0_11;
    param_3 = uVar5;
  }
  else {
    if ((param_2 & 0x7fff) == 0x7c00) {
      uVar5 = 0;
      goto LAB_1001bd04;
    }
    bVar4 = false;
    fVar6 = extraout_r0_09;
  }
  if ((param_3 & 0x7fff) == 0x7c00) {
    uVar5 = 0x3c00;
LAB_1001bd98:
    uVar5 = FUN_100299e0(uVar5);
    FUN_100299e0(uVar5);
    fVar6 = extraout_r0_12;
  }
  else {
    if ((param_4 & 0x7fff) == 0x7c00) {
      uVar5 = 0;
      goto LAB_1001bd98;
    }
    if (!bVar4) {
      if ((extraout_r0_03 & 0x7fff) != 0x7c00) {
        uVar5 = (uint)((extraout_r0_02 & 0x7fff) == 0x7c00);
        bVar4 = uVar5 == 0;
        if (bVar4) {
          uVar5 = LZCOUNT((extraout_r0_06 & 0x7fff) - 0x7c00);
        }
        if ((bVar4 && uVar5 >> 5 == 0) && ((extraout_r0_05 & 0x7fff) != 0x7c00)) goto LAB_1001bfb8;
      }
      uVar5 = FUN_100299e0((uint)fVar6);
      uVar5 = FUN_100299e0(uVar5);
      uVar5 = FUN_100299e0(uVar5);
      FUN_100299e0(uVar5);
      fVar6 = extraout_r0_22;
    }
  }
  puVar3 = (undefined2 *)((int)&local_70 + 2);
  uVar5 = FUN_100299e0((uint)fVar6);
  uVar5 = FUN_100299e0(uVar5);
  FUN_100299e0(uVar5);
  uVar5 = FUN_100299e0((uint)(extraout_r0_14 * extraout_r0_13));
  uVar5 = FUN_10028e38(uVar5);
  uVar5 = FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38(uVar5);
  FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38((uint)(extraout_r0_17 - extraout_r0_16));
  FUN_100299e0(uVar5);
  FUN_10028e38((uint)(extraout_r0_18 * INFINITY));
  uVar5 = FUN_10028e38((uint)(extraout_r0_15 * extraout_r0_13));
  uVar5 = FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38(uVar5);
  FUN_100299e0(uVar5);
  uVar5 = FUN_10028e38((uint)(extraout_r0_20 + extraout_r0_19));
  FUN_100299e0(uVar5);
  FUN_10028e38((uint)(extraout_r0_21 * INFINITY));
  puVar1 = &local_70;
  uVar2 = extraout_r0_01;
LAB_1001bfc2:
  *puVar3 = uVar2;
  return *puVar1;
}

