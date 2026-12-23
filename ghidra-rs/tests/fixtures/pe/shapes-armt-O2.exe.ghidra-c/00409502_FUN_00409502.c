
undefined8 FUN_00409502(int param_1,int param_2,uint param_3,uint param_4)

{
  bool bVar1;
  int iVar2;
  undefined4 uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
  uVar5 = param_4 & 0x7fffffff;
  uVar6 = uVar5 >> 0x10;
  if (uVar6 == 0x7fff) {
    uVar3 = 0x7fffffff;
    bVar1 = -param_3 < (uint)((uint)-param_2 < (uint)(param_1 == 0));
    if (0x7ffeffff < uVar5 && (uint)bVar1 <= 0x7fff0000 - uVar5) {
      uVar3 = 0x80000000;
    }
    return CONCAT44((0x7fff0000 - uVar5) - (uint)!bVar1,uVar3);
  }
  if (uVar6 != 0) {
    return CONCAT44(param_2,uVar6 - 0x3fff);
  }
  if ((param_2 == 0 && uVar5 == 0) && (param_1 == 0 && param_3 == 0)) {
    return CONCAT44(param_2,0x80000000);
  }
  iVar4 = LZCOUNT(param_3) + 0x20;
  iVar2 = LZCOUNT(param_1) + 0x20;
  if (uVar5 != 0) {
    iVar4 = LZCOUNT(uVar5);
  }
  if (param_2 != 0) {
    iVar2 = LZCOUNT(param_2);
  }
  if ((param_3 | uVar5) == 0) {
    iVar4 = iVar2 + 0x40;
  }
  return CONCAT44(param_3 | uVar5,-0x3fef - iVar4);
}

