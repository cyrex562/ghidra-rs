
void FUN_14005c590(longlong param_1,uint param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  longlong lVar3;
  
  lVar1 = *(longlong *)(param_1 + 0x138);
  if ((lVar1 != 0) && (0 < *(short *)(lVar1 + 0x36))) {
    lVar3 = *(longlong *)(lVar1 + 8);
    uVar2 = (ulonglong)((int)*(short *)(lVar1 + 0x36) - 1);
    *(uint *)(lVar3 + 8 + uVar2 * 0x18) =
         *(uint *)(lVar3 + 8 + uVar2 * 0x18) & 0xfffffff0 | param_2 & 0xf;
    *(byte *)(lVar1 + 0x31) = *(byte *)(lVar1 + 0x31) | 8;
    if ((*(byte *)(lVar3 + 0x12 + uVar2 * 0x18) & 8) != 0) {
      for (lVar3 = *(longlong *)(lVar1 + 0x10); lVar3 != 0; lVar3 = *(longlong *)(lVar3 + 0x28)) {
        if (*(short *)(lVar1 + 0x36) + -1 == (int)**(short **)(lVar3 + 8)) {
          *(byte *)(lVar3 + 100) = *(byte *)(lVar3 + 100) | 8;
        }
      }
    }
  }
  return;
}

