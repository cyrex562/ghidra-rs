
uint FUN_140001af0(longlong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  
  if ((int)param_2 < 1) {
    uVar1 = 0xffff;
  }
  else {
    uVar1 = 0xffff;
    uVar2 = 0;
    do {
      uVar1 = (uint)*(ushort *)
                     (&DAT_14002b390 +
                     (ulonglong)((uint)(*(byte *)(param_1 + uVar2) >> 4) ^ uVar1 >> 0xc) * 2) ^
              uVar1 << 4;
      uVar1 = (uint)(ushort)((ushort)(uVar1 << 4) ^
                            *(ushort *)
                             (&DAT_14002b390 +
                             (ulonglong)((uVar1 >> 0xc ^ (uint)*(byte *)(param_1 + uVar2)) & 0xf) *
                             2));
      uVar2 = uVar2 + 1;
    } while (param_2 != uVar2);
  }
  return uVar1;
}

