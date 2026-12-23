
ulong128 * __cdecl __fixunshfti(ulong128 *__return_storage_ptr__,float2 param_1)

{
  ushort uVar1;
  uint uVar2;
  ulong128 *puVar3;
  undefined1 in_XMM0 [16];
  
  uVar2 = (ushort)(in_XMM0._0_2_ >> 10) & 0x1f;
  puVar3 = (ulong128 *)(ulonglong)uVar2;
  uVar1 = (ushort)uVar2;
  if ((0xe < uVar1 && -1 < (short)in_XMM0._0_2_) && (uVar1 != 0x1f)) {
    if (uVar1 < 0x19) {
      puVar3 = (ulong128 *)((ulonglong)(byte)(9 - (in_XMM0[1] >> 2)) & 0xffffffffffffff0f);
    }
    else {
      puVar3 = (ulong128 *)0x0;
    }
  }
  return puVar3;
}

