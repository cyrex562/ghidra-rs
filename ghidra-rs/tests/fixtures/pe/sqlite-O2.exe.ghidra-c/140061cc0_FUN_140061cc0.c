
void FUN_140061cc0(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  int iVar2;
  longlong lVar3;
  int iVar4;
  longlong lVar5;
  
  if (*(longlong *)(param_2 + 0x50) != 0) {
    lVar3 = 0;
    lVar5 = param_2;
    iVar2 = 1;
    do {
      iVar4 = iVar2;
      *(longlong *)(lVar5 + 0x58) = lVar3;
      *(byte *)(lVar5 + 5) = *(byte *)(lVar5 + 5) | 1;
      lVar1 = *(longlong *)(lVar5 + 0x50);
      if (lVar1 == 0) goto LAB_140061d65;
    } while ((*(longlong *)(lVar1 + 0x48) == 0) &&
            (lVar3 = lVar5, lVar5 = lVar1, iVar2 = iVar4 + 1, *(longlong *)(lVar1 + 0x60) == 0));
    iVar4 = iVar4 + 1;
    FUN_1400117e0(param_1);
LAB_140061d65:
    if ((((*(byte *)(param_2 + 5) & 4) == 0) && (0 < *(int *)(*param_1 + 0x98))) &&
       (*(int *)(*param_1 + 0x98) < iVar4)) {
      FUN_1400117e0(param_1);
    }
  }
  return;
}

