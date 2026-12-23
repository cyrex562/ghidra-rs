
void FUN_1000e24a(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5)

{
  bool bVar1;
  uint uVar2;
  ushort uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  int local_30;
  uint uStack_2c;
  uint local_28;
  uint uStack_24;
  
  uVar5 = param_5 & 0x7fff;
  if (uVar5 == 0 && (param_3 == 0 && param_4 == 0)) {
    iVar4 = 0;
    uVar2 = 0;
    uVar5 = 0;
  }
  else {
    if (uVar5 == 0x7fff) {
      uVar5 = param_4 >> 0xf | 0x7fff0000;
      uVar2 = param_3 >> 0xf | param_4 << 0x11;
    }
    else {
      uVar2 = param_3 >> 0xf | param_4 << 0x11;
      if (-1 < (int)param_4) {
        iVar4 = param_3 << 0x11;
        uVar5 = param_4 >> 0xf;
        goto LAB_1000e2b4;
      }
      uVar5 = uVar5 << 0x10 | (param_4 & 0x7fff8000) >> 0xf;
    }
    iVar4 = param_3 << 0x11;
  }
LAB_1000e2b4:
  FUN_1000e360(&local_30,uVar2,0,iVar4,uVar2,uVar5 | (param_5 & 0x8000) << 0x10);
  uVar2 = uStack_24 & 0x7fffffff;
  uVar7 = uStack_2c >> 0x11 | local_28 << 0xf;
  uVar5 = uStack_24 << 0xf | local_28 >> 0x11 | 0x80000000;
  if (0x7ffeffff < uVar2 &&
      (uint)(-local_28 < (uint)(-uStack_2c < (uint)(local_30 == 0))) <= 0x7fff0000 - uVar2) {
    uVar3 = 0x7fff;
    goto LAB_1000e344;
  }
  uVar6 = uStack_2c & 0x1ffff;
  uVar2 = uVar2 >> 0x10;
  if (uVar6 < 0x10000 || 0x10000 - uVar6 < (uint)(local_30 == 0)) {
    if (uVar6 == 0x10000 && local_30 == 0) {
      uVar6 = uStack_2c >> 0x11 & 1;
      bVar8 = CARRY4(uVar7,uVar6);
      uVar7 = uVar7 + uVar6;
      goto LAB_1000e326;
    }
  }
  else {
    bVar8 = 0xfffffffe < uVar7;
    uVar7 = uVar7 + 1;
LAB_1000e326:
    bVar1 = CARRY4(uVar5,(uint)bVar8);
    uVar5 = uVar5 + bVar8;
    uVar2 = uVar2 + bVar1;
    if (bVar1) {
      uVar5 = uVar5 | 0x80000000;
    }
  }
  uVar3 = (ushort)uVar2;
  if (uVar2 == 0) {
    uVar5 = uVar5 & 0x7fffffff;
    uVar3 = 0;
  }
LAB_1000e344:
  *param_1 = uVar7;
  param_1[1] = uVar5;
  if (0x7fffffff < uStack_24) {
    uVar3 = uVar3 | 0x8000;
  }
  *(ushort *)(param_1 + 2) = uVar3;
  return;
}

