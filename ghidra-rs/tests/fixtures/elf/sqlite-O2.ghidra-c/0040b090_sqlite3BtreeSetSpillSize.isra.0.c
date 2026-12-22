
ulong sqlite3BtreeSetSpillSize_isra_0(long param_1,long *param_2,uint param_3)

{
  long lVar1;
  ulong uVar2;
  ulong uVar3;
  
  param_2[1] = param_1;
  lVar1 = *(long *)(*param_2 + 0x118);
  if (param_3 == 0) {
    param_3 = *(uint *)(lVar1 + 0x20);
  }
  else if ((int)param_3 < 0) {
    param_3 = (uint)(((long)(int)param_3 * -0x400) /
                    (long)(*(int *)(lVar1 + 0x28) + *(int *)(lVar1 + 0x24)));
    *(uint *)(lVar1 + 0x20) = param_3;
  }
  else {
    *(uint *)(lVar1 + 0x20) = param_3;
  }
  uVar2 = (ulong)*(int *)(lVar1 + 0x1c);
  if ((*(int *)(lVar1 + 0x1c) < 0) &&
     (uVar2 = (long)(uVar2 * -0x400) / (long)(*(int *)(lVar1 + 0x28) + *(int *)(lVar1 + 0x24)),
     1000000000 < (long)uVar2)) {
    uVar2 = 1000000000;
  }
  uVar3 = uVar2 & 0xffffffff;
  if ((int)uVar2 <= (int)param_3) {
    uVar3 = (ulong)param_3;
  }
  return uVar3;
}

