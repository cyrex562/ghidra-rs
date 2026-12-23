
void FUN_140023640(longlong param_1,uint param_2)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  
  iVar1 = *(int *)(param_1 + 0x80);
  if (0 < iVar1) {
    lVar2 = 0x18;
    lVar3 = 0;
    do {
      if (param_2 <= *(uint *)(*(longlong *)(param_1 + 0x78) + lVar2)) {
        FUN_140023c70(*(uint **)(*(longlong *)(param_1 + 0x78) + -8 + lVar2),param_2);
        iVar1 = *(int *)(param_1 + 0x80);
      }
      lVar3 = lVar3 + 1;
      lVar2 = lVar2 + 0x38;
    } while (lVar3 < iVar1);
  }
  return;
}

