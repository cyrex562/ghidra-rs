
undefined8 FUN_14009a8b0(longlong param_1,char *param_2)

{
  ulonglong *puVar1;
  ushort uVar2;
  longlong lVar3;
  ushort uVar4;
  ulonglong uVar5;
  
  if ((*param_2 == -0x5a) &&
     (*(int *)(*(longlong *)(param_1 + 0x28) + 0x44) == *(int *)(param_2 + 0x2c))) {
    uVar2 = *(ushort *)(param_2 + 0x30);
    if (-1 < (longlong)(short)uVar2) {
      lVar3 = *(longlong *)(param_2 + 0x40);
      if (((*(byte *)(lVar3 + 0x30) & 0x60) == 0) ||
         ((*(byte *)(*(longlong *)(lVar3 + 8) + 0x12 + (longlong)(short)uVar2 * 0x18) & 0x60) == 0))
      {
        uVar4 = 0x3f;
        if (uVar2 < 0x3f) {
          uVar4 = uVar2;
        }
        uVar5 = 1L << ((byte)uVar4 & 0x3f);
      }
      else {
        uVar5 = ~(-1L << ((byte)*(short *)(lVar3 + 0x36) & 0x3f));
        if (0x3f < *(short *)(lVar3 + 0x36)) {
          uVar5 = 0xffffffffffffffff;
        }
      }
      puVar1 = (ulonglong *)(*(longlong *)(param_1 + 0x28) + 0x58);
      *puVar1 = *puVar1 | uVar5;
    }
  }
  return 0;
}

