
ulonglong FUN_1400401d0(longlong param_1,uint param_2,ulonglong param_3,longlong *param_4)

{
  int iVar1;
  uint uVar2;
  ulonglong uVar3;
  longlong *plVar4;
  
  *(undefined2 *)(param_4 + 1) = 1;
  iVar1 = (int)param_3;
  if ((ulonglong)*(uint *)(*(longlong *)(param_1 + 0x20) + 0x40) *
      (ulonglong)*(uint *)(*(longlong *)(param_1 + 0x20) + 0x34) < (ulonglong)(iVar1 + param_2)) {
    uVar3 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x13266)
    ;
  }
  else {
    if ((int)param_4[4] < iVar1 + 1) {
      uVar3 = FUN_140032d90(param_4,iVar1 + 1,0);
      if ((int)uVar3 != 0) {
        return uVar3 & 0xffffffff;
      }
      plVar4 = (longlong *)param_4[2];
    }
    else {
      plVar4 = (longlong *)param_4[3];
      param_4[2] = (longlong)plVar4;
      *(undefined2 *)(param_4 + 1) = 1;
    }
    uVar2 = FUN_14002d250(param_1,param_2,param_3,plVar4,0);
    if (uVar2 == 0) {
      *(undefined1 *)(param_4[2] + (param_3 & 0xffffffff)) = 0;
      *(undefined2 *)(param_4 + 1) = 0x10;
      *(int *)((longlong)param_4 + 0xc) = iVar1;
      uVar3 = 0;
    }
    else {
      uVar3 = (ulonglong)uVar2;
      if (((*(byte *)((longlong)param_4 + 9) & 0x24) != 0) || ((int)param_4[4] != 0)) {
        FUN_140032b50(param_4);
      }
    }
  }
  return uVar3;
}

