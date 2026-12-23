
void FUN_140080d00(longlong *param_1,byte param_2,uint param_3)

{
  longlong *plVar1;
  uint uVar2;
  
  plVar1 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar1 = param_1;
  }
  uVar2 = 1 << ((byte)param_3 & 0x1f);
  if (((*(uint *)((longlong)plVar1 + 0x74) >> (param_3 & 0x1f) & 1) == 0) &&
     (*(uint *)((longlong)plVar1 + 0x74) = *(uint *)((longlong)plVar1 + 0x74) | uVar2, param_3 == 1)
     ) {
    FUN_140020ab0(plVar1);
  }
  *(uint *)(plVar1 + 0xe) = *(uint *)(plVar1 + 0xe) | uVar2;
  *(byte *)(plVar1 + 4) = *(byte *)(plVar1 + 4) | param_2;
  return;
}

