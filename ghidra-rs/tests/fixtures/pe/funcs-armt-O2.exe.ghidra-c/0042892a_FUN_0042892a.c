
void FUN_0042892a(uint *param_1,undefined4 param_2,int param_3,uint param_4,uint param_5,
                 uint param_6)

{
  bool bVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  
  uVar4 = param_6 & 0x7fffffff;
  uVar6 = param_4 >> 0x11 | param_5 << 0xf;
  uVar5 = param_6 << 0xf | param_5 >> 0x11 | 0x80000000;
  if (0x7ffeffff < uVar4 &&
      (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0))) <= 0x7fff0000 - uVar4) {
    uVar3 = 0x7fff;
    goto LAB_004289b4;
  }
  uVar2 = param_4 & 0x1ffff;
  uVar4 = uVar4 >> 0x10;
  if (uVar2 < 0x10000 || 0x10000 - uVar2 < (uint)(param_3 == 0)) {
    if (uVar2 == 0x10000 && param_3 == 0) {
      uVar2 = param_4 >> 0x11 & 1;
      bVar7 = CARRY4(uVar6,uVar2);
      uVar6 = uVar6 + uVar2;
      goto LAB_00428994;
    }
  }
  else {
    bVar7 = 0xfffffffe < uVar6;
    uVar6 = uVar6 + 1;
LAB_00428994:
    bVar1 = CARRY4(uVar5,(uint)bVar7);
    uVar5 = uVar5 + bVar7;
    uVar4 = uVar4 + bVar1;
    if (bVar1) {
      uVar5 = uVar5 | 0x80000000;
    }
  }
  uVar3 = (ushort)uVar4;
  if (uVar4 == 0) {
    uVar5 = uVar5 & 0x7fffffff;
    uVar3 = 0;
  }
LAB_004289b4:
  *param_1 = uVar6;
  param_1[1] = uVar5;
  if (0x7fffffff < param_6) {
    uVar3 = uVar3 | 0x8000;
  }
  *(ushort *)(param_1 + 2) = uVar3;
  return;
}

