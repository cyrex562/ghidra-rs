
void sqlite3BtreeGetMeta(long *param_1,int param_2,uint *param_3)

{
  long *plVar1;
  uint uVar2;
  
  plVar1 = (long *)param_1[1];
  plVar1[1] = *param_1;
  if (param_2 == 0xf) {
    *param_3 = *(int *)((long)param_1 + 0x1c) + *(int *)(*plVar1 + 0x84);
    return;
  }
  uVar2 = *(uint *)(*(long *)(plVar1[3] + 0x50) + (long)(param_2 << 2) + 0x24);
  uVar2 = (uVar2 & 0xff00ff00) >> 8 | (uVar2 & 0xff00ff) << 8;
  *param_3 = uVar2 >> 0x10 | uVar2 << 0x10;
  return;
}

