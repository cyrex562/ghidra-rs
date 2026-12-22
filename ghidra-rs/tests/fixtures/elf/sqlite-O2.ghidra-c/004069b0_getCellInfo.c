
void getCellInfo(long param_1)

{
  ushort uVar1;
  long lVar2;
  
  if (*(short *)(param_1 + 0x46) == 0) {
    lVar2 = *(long *)(param_1 + 0x88);
    *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) | 2;
    uVar1 = *(ushort *)
             (*(long *)(lVar2 + 0x60) + (long)(int)((uint)*(ushort *)(param_1 + 0x56) * 2));
                    /* WARNING: Could not recover jumptable at 0x004069f8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(lVar2 + 0x80))
              (lVar2,(ulong)((uVar1 << 8 | uVar1 >> 8) & *(ushort *)(lVar2 + 0x1a)) +
                     *(long *)(lVar2 + 0x50),param_1 + 0x30);
    return;
  }
  return;
}

