
void FUN_1400406e0(longlong param_1,uint param_2)

{
  ushort *puVar1;
  longlong lVar2;
  int iVar3;
  longlong lVar4;
  longlong lVar5;
  
  if (-1 < (int)param_2) {
    lVar4 = *(longlong *)(param_1 + 0x20);
    puVar1 = (ushort *)(*(longlong *)(lVar4 + 0x18 + (ulonglong)param_2 * 0x20) + 0x72);
    *puVar1 = *puVar1 | 8;
    puVar1 = (ushort *)(*(longlong *)(lVar4 + 0x38) + 0x72);
    *puVar1 = *puVar1 | 8;
    *(byte *)(param_1 + 0x2c) = *(byte *)(param_1 + 0x2c) & 0xef;
  }
  if (*(int *)(param_1 + 0x48) == 0) {
    iVar3 = *(int *)(param_1 + 0x28);
    if (0 < iVar3) {
      lVar5 = 0x18;
      lVar4 = 0;
      do {
        lVar2 = *(longlong *)(*(longlong *)(param_1 + 0x20) + lVar5);
        if ((*(byte *)(lVar2 + 0x72) & 8) != 0) {
          FUN_1400437e0(lVar2);
          iVar3 = *(int *)(param_1 + 0x28);
        }
        lVar4 = lVar4 + 1;
        lVar5 = lVar5 + 0x20;
      } while (lVar4 < iVar3);
    }
  }
  return;
}

