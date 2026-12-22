
ulong walHashGet(long param_1,ulong param_2,long *param_3)

{
  ulong uVar1;
  ulong uVar2;
  long lVar3;
  
  if ((int)param_2 < *(int *)(param_1 + 0x28)) {
    lVar3 = *(long *)(*(long *)(param_1 + 0x30) + (long)(int)param_2 * 8);
    param_3[1] = lVar3;
    if (lVar3 != 0) {
      uVar1 = 0;
      goto LAB_0041dce2;
    }
  }
  uVar1 = walIndexPageRealloc(param_1,param_2,param_3 + 1);
  param_2 = param_2 & 0xffffffff;
  lVar3 = param_3[1];
  if (lVar3 == 0) {
    uVar2 = uVar1 & 0xffffffff;
    if ((int)uVar1 == 0) {
      uVar2 = 1;
    }
    return uVar2;
  }
LAB_0041dce2:
  *param_3 = lVar3 + 0x4000;
  if ((int)param_2 == 0) {
    *(undefined4 *)(param_3 + 2) = 0;
    param_3[1] = lVar3 + 0x88;
    return uVar1;
  }
  *(int *)(param_3 + 2) = (int)param_2 * 0x1000 + -0x22;
  return uVar1;
}

