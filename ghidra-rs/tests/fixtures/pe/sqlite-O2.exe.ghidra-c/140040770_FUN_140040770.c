
void FUN_140040770(longlong *param_1,int param_2,uint *param_3)

{
  longlong *plVar1;
  uint uVar2;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  if (param_2 == 0xf) {
    uVar2 = *(int *)((longlong)param_1 + 0x1c) + *(int *)(*plVar1 + 0x84);
  }
  else {
    uVar2 = *(uint *)(*(longlong *)(plVar1[3] + 0x50) + 0x24 + (longlong)param_2 * 4);
    uVar2 = uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
  }
  *param_3 = uVar2;
  return;
}

